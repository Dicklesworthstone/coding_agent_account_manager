package authfile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
)

// ErrGeminiExternalADC indicates that the selected Vertex credential lies
// outside Gemini's captured files. Local expiry and renewal are unknown.
var ErrGeminiExternalADC = fmt.Errorf("%w: selected Vertex ADC is outside the captured Gemini files", ErrNoCredentials)

// GeminiLaunchPlan binds a native child environment to one captured login.
// It contains credentials and must never be logged. In particular, removing an
// inherited variable is insufficient: Gemini loads the first project dotenv
// before its home dotenv, and only already-defined variables resist that load.
type GeminiLaunchPlan struct {
	source        *LiveAuthSnapshot
	identity      *AccountIdentity
	authType      string
	credentialEnv map[string]string
	environment   map[string]string
	policies      []*isolatedSourceFile
	policyLayers  []geminiLaunchPolicy
}

func (p *GeminiLaunchPlan) String() string   { return "<Gemini native launch plan>" }
func (p *GeminiLaunchPlan) GoString() string { return p.String() }

// Environment returns an independent map so a caller cannot change the
// captured launch or the compatibility constraint for an in-process handoff.
func (p *GeminiLaunchPlan) Environment() map[string]string { return maps.Clone(p.environment) }

// Identity is the selected grant from the same capture as Environment, never a
// later read of the native files or a saved profile with the same display name.
func (p *GeminiLaunchPlan) Identity() *AccountIdentity { return p.identity }

// AuthType reports the selected native method, without exposing its grant.
func (p *GeminiLaunchPlan) AuthType() string { return p.authType }

// CaptureGeminiLaunchPlan is bounded and read-only. Native OAuth uses the
// actual oauth_creds.json cache; legacy settings-only grants and external ADC
// cannot be made runnable by merely advertising an OAuth environment.
func CaptureGeminiLaunchPlan(fileSet AuthFileSet, workDir string, expected *AccountIdentity) (*GeminiLaunchPlan, error) {
	source, err := CaptureLiveAuth(fileSet)
	if err != nil {
		return nil, err
	}
	env, mode, err := geminiLaunchEnvironment(fileSet, source.state)
	if err != nil {
		return nil, err
	}
	observed := accountIdentity(source.state)
	if observed == nil || !observed.SameCredential(observed) {
		return nil, fmt.Errorf("native Gemini login has no comparable captured credential")
	}
	if expected != nil && !expected.SameCredential(observed) {
		return nil, fmt.Errorf("native Gemini credential changed after account selection; refusing launch")
	}
	plan := &GeminiLaunchPlan{
		source: source, identity: observed, authType: mode,
		credentialEnv: env, environment: maps.Clone(env),
	}
	if err := plan.capturePolicies(workDir, source.state.files["settings.json"]); err != nil {
		return nil, err
	}
	if err := plan.CheckUnchanged(fileSet); err != nil {
		return nil, err
	}
	return plan, nil
}

// CheckUnchanged closes the capture-to-launch interval. It checks the native
// grant, auth selection and policy files; it cannot prove which account an
// already-running process holds in memory.
func (p *GeminiLaunchPlan) CheckUnchanged(fileSet AuthFileSet) error {
	if p == nil || p.source == nil {
		return fmt.Errorf("native Gemini launch capture is unavailable")
	}
	if err := p.source.CheckUnchanged(fileSet); err != nil {
		return fmt.Errorf("native Gemini authentication changed before launch: %w", err)
	}
	return p.checkPolicies()
}

func (p *GeminiLaunchPlan) checkPolicies() error {
	for _, source := range p.policies {
		if err := source.unchanged(); err != nil {
			return fmt.Errorf("gemini authentication policy changed before launch: %w", err)
		}
	}
	return nil
}

func geminiLaunchEnvironment(fileSet AuthFileSet, state switchState) (map[string]string, string, error) {
	if fileSet.Tool != "gemini" || state.provider != "gemini" {
		return nil, "", fmt.Errorf("native Gemini launch requires a Gemini authentication capture")
	}
	var dir string
	for _, spec := range fileSet.Files {
		path, err := filepath.Abs(spec.Path)
		if err != nil {
			return nil, "", err
		}
		parent := filepath.Dir(path)
		if dir != "" && dir != parent {
			return nil, "", fmt.Errorf("gemini native authentication files must share one .gemini directory")
		}
		dir = parent
	}
	if dir == "" || filepath.Base(dir) != ".gemini" {
		return nil, "", fmt.Errorf("native Gemini requires a .gemini directory beneath GEMINI_CLI_HOME; use GEMINI_CLI_HOME for custom homes instead of an arbitrary GEMINI_HOME alias")
	}
	if err := validateSelectionState(fileSet, state); err != nil {
		return nil, "", err
	}
	if _, err := ValidateGeminiCapturedAuth(state.files["settings.json"], state.files[".env"]); err != nil {
		return nil, "", err
	}
	values, err := ParseGeminiEnv(state.files[".env"])
	if err != nil {
		return nil, "", fmt.Errorf("native Gemini dotenv is malformed")
	}
	env := map[string]string{
		"GEMINI_HOME": dir, "GEMINI_CLI_HOME": filepath.Dir(dir),
		"GEMINI_API_KEY": "", "GOOGLE_API_KEY": "",
		"GOOGLE_GENAI_USE_GCA": "false", "GOOGLE_GENAI_USE_VERTEXAI": "false",
		"GOOGLE_CLOUD_ACCESS_TOKEN": "", "GOOGLE_APPLICATION_CREDENTIALS": "",
		"GEMINI_FORCE_ENCRYPTED_FILE_STORAGE": "false",
		"GOOGLE_GEMINI_BASE_URL":              "", "GOOGLE_VERTEX_BASE_URL": "", "CODE_ASSIST_ENDPOINT": "",
		"GEMINI_CLI_CUSTOM_HEADERS": "", "GEMINI_API_KEY_AUTH_MECHANISM": "x-goog-api-key",
		"CLOUD_SHELL": "false", "GEMINI_CLI_USE_COMPUTE_ADC": "false",
		"CLOUDSDK_CONFIG": "",
	}
	// Billing/project context belongs to the selected native account. Keep
	// its captured values and define absent ones so project dotenv cannot
	// supply another account's cloud project or quota attribution.
	for _, key := range []string{
		"GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT_ID", "GCLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT",
		"GOOGLE_CLOUD_QUOTA_PROJECT", "GOOGLE_CLOUD_LOCATION",
	} {
		env[key] = values[key]
	}
	mode := "oauth-personal"
	switch state.authMethod {
	case "api-key":
		key, err := GeminiSelectedAPIKey(state.files[".env"])
		if err != nil {
			return nil, "", err
		}
		env["GEMINI_API_KEY"], mode = key, "gemini-api-key"
	case "oauth":
		cache, present := state.files["oauth_creds.json"]
		if !present {
			return nil, "", fmt.Errorf("native Gemini OAuth requires oauth_creds.json; complete a native login before running this account")
		}
		if err := validateGeminiSelectionOAuth(cache); err != nil {
			return nil, "", err
		}
		var native struct {
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
		}
		if json.Unmarshal(cache, &native) != nil || native.Access == "" && native.Refresh == "" {
			return nil, "", fmt.Errorf("native Gemini OAuth cache has no supported native grant")
		}
		env["GOOGLE_GENAI_USE_GCA"] = "true"
	default:
		return nil, "", ErrGeminiExternalADC
	}
	return env, mode, nil
}

type geminiLaunchPolicy struct {
	selected, enforced *string
	external           *bool
}

func (p *geminiLaunchPolicy) overlay(next geminiLaunchPolicy) {
	if next.selected != nil {
		p.selected = next.selected
	}
	if next.enforced != nil {
		p.enforced = next.enforced
	}
	if next.external != nil {
		p.external = next.external
	}
}

func parseGeminiLaunchPolicy(data []byte) (geminiLaunchPolicy, error) {
	var policy geminiLaunchPolicy
	if data == nil {
		return policy, nil
	}
	// Native project/system settings accept JSON comments. Inspect those
	// documents without interpreting comment text as an authentication field.
	data, err := geminiSettingsWithoutComments(data)
	if err != nil {
		return policy, err
	}
	object, err := discoveryObject(data)
	if err != nil {
		return policy, fmt.Errorf("gemini settings must contain a JSON object")
	}
	read := func(object map[string]json.RawMessage, key string) (*string, error) {
		if _, present := object[key]; !present {
			return nil, nil
		}
		value, err := isolatedSelectionString(object, key)
		if err != nil || strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("gemini %s must be a nonempty string", key)
		}
		return &value, nil
	}
	policy.selected, err = read(object, "selectedAuthType")
	if err != nil {
		return policy, err
	}
	securityRaw, present := object["security"]
	if !present {
		return policy, nil
	}
	security, err := discoveryObject(securityRaw)
	if err != nil {
		return policy, fmt.Errorf("gemini security must be an object")
	}
	authRaw, present := security["auth"]
	if !present {
		return policy, nil
	}
	auth, err := discoveryObject(authRaw)
	if err != nil {
		return policy, fmt.Errorf("gemini security.auth must be an object")
	}
	selected, err := read(auth, "selectedType")
	if err != nil {
		return policy, err
	}
	if selected != nil {
		if policy.selected != nil && *policy.selected != *selected {
			return policy, fmt.Errorf("gemini settings contain conflicting authentication selections")
		}
		policy.selected = selected
	}
	policy.enforced, err = read(auth, "enforcedType")
	if err != nil {
		return policy, err
	}
	if raw, present := auth["useExternal"]; present {
		if json.Unmarshal(raw, &policy.external) != nil || policy.external == nil {
			return policy, fmt.Errorf("gemini security.auth.useExternal must be a boolean")
		}
	}
	return policy, nil
}

func geminiSettingsWithoutComments(data []byte) ([]byte, error) {
	cleaned := bytes.Clone(data)
	quoted, line, block := false, false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		switch {
		case line:
			if c == '\n' || c == '\r' {
				line = false
			} else {
				cleaned[i] = ' '
			}
		case block:
			if c == '*' && i+1 < len(data) && data[i+1] == '/' {
				cleaned[i], cleaned[i+1] = ' ', ' '
				i++
				block = false
			} else if c != '\n' && c != '\r' {
				cleaned[i] = ' '
			}
		case quoted:
			switch c {
			case '\\':
				i++ // A quoted slash or quote is not a comment delimiter.
			case '"':
				quoted = false
			}
		case c == '"':
			quoted = true
		case c == '/' && i+1 < len(data) && (data[i+1] == '/' || data[i+1] == '*'):
			line, block = data[i+1] == '/', data[i+1] == '*'
			cleaned[i], cleaned[i+1] = ' ', ' '
			i++
		}
	}
	if block {
		return nil, fmt.Errorf("gemini settings contain an unterminated comment")
	}
	return cleaned, nil
}

// CaptureGeminiAPIKeyPolicy checks the same settings layers as native launch
// for an isolated, already selected API key. Reuse the captured user settings
// without opening the live account or an unused OAuth cache. The caller owns
// the user-file guard and must retain the returned policy guard until startup.
func CaptureGeminiAPIKeyPolicy(workDir, geminiHome string, settings []byte) (map[string]string, func() error, error) {
	plan := &GeminiLaunchPlan{
		authType:      "gemini-api-key",
		credentialEnv: map[string]string{"GEMINI_HOME": geminiHome},
		environment:   make(map[string]string),
	}
	if err := plan.capturePolicies(workDir, settings); err != nil {
		return nil, nil, err
	}
	return plan.Environment(), plan.checkPolicies, nil
}

func (p *GeminiLaunchPlan) capturePolicies(workDir string, userSettings []byte) error {
	if workDir == "" {
		var err error
		workDir, err = os.Getwd()
		if err != nil {
			return err
		}
	}
	workDir, err := filepath.Abs(workDir)
	if err != nil {
		return err
	}
	systemPath := os.Getenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH")
	if systemPath == "" {
		switch runtime.GOOS {
		case "darwin":
			systemPath = "/Library/Application Support/GeminiCli/settings.json"
		case "windows":
			systemPath = `C:\ProgramData\gemini-cli\settings.json`
		default:
			systemPath = "/etc/gemini-cli/settings.json"
		}
	}
	// Relative override paths are resolved by the child from its workdir.
	resolve := func(path string) string {
		if !filepath.IsAbs(path) {
			path = filepath.Join(workDir, path)
		}
		return filepath.Clean(path)
	}
	systemPath = resolve(systemPath)
	defaultsPath := os.Getenv("GEMINI_CLI_SYSTEM_DEFAULTS_PATH")
	if defaultsPath == "" {
		defaultsPath = filepath.Join(filepath.Dir(systemPath), "system-defaults.json")
	}
	defaultsPath = resolve(defaultsPath)
	p.environment["GEMINI_CLI_SYSTEM_SETTINGS_PATH"] = systemPath
	p.environment["GEMINI_CLI_SYSTEM_DEFAULTS_PATH"] = defaultsPath
	projectPath := filepath.Join(workDir, ".gemini", "settings.json")
	nativePath := filepath.Join(p.credentialEnv["GEMINI_HOME"], "settings.json")
	// Gemini does not load a separate workspace layer when the workspace is
	// its user home. Freezing that same mutable account file as an external
	// policy would incorrectly prevent a later legitimate OAuth handoff.
	if sameGeminiSettingsPath(projectPath, nativePath) {
		projectPath = ""
	}
	for _, source := range []struct {
		path string
		data []byte
	}{
		{path: defaultsPath},
		{data: userSettings},
		{path: projectPath},
		{path: systemPath},
	} {
		data := source.data
		if source.path != "" {
			captured, err := readIsolatedSourceFile(source.path, false, MaxDiscoveryFileBytes)
			if err != nil {
				return fmt.Errorf("capture Gemini launch policy: %w", err)
			}
			p.policies = append(p.policies, captured)
			data = captured.data
		}
		policy, err := parseGeminiLaunchPolicy(data)
		if err != nil {
			return err
		}
		p.policyLayers = append(p.policyLayers, policy)
	}
	return p.checkPolicySelection(userSettings, p.authType)
}

func (p *GeminiLaunchPlan) checkPolicySelection(userSettings []byte, mode string) error {
	if len(p.policyLayers) != 4 {
		return fmt.Errorf("gemini launch policy capture is unavailable")
	}
	userPolicy, err := parseGeminiLaunchPolicy(userSettings)
	if err != nil {
		return err
	}
	// Native workspace settings apply only when the workspace is trusted.
	// Do not force trust or let an untrusted project's false/compatible value
	// conceal an unsafe default. Both possible native merges must use this
	// account unless exact native trust state is captured in a future adapter.
	for _, includeWorkspace := range []bool{false, true} {
		combined := p.policyLayers[0]
		combined.overlay(userPolicy)
		if includeWorkspace {
			combined.overlay(p.policyLayers[2])
		}
		combined.overlay(p.policyLayers[3])
		if combined.selected != nil && *combined.selected != mode {
			return fmt.Errorf("gemini project or system authentication selection conflicts with the selected native account")
		}
		if combined.enforced != nil && *combined.enforced != mode {
			return fmt.Errorf("gemini enforced authentication policy conflicts with the selected native account")
		}
		if combined.external != nil && *combined.external {
			return fmt.Errorf("gemini external authentication does not use the captured native login")
		}
	}
	return nil
}

func sameGeminiSettingsPath(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	left, leftErr := filepath.EvalSymlinks(filepath.Dir(a))
	right, rightErr := filepath.EvalSymlinks(filepath.Dir(b))
	return leftErr == nil && rightErr == nil && left == right && filepath.Base(a) == filepath.Base(b)
}

// GeminiHandoffConstraint captures a saved target after checking it against
// the immutable environment of a running Gemini child. Unlike a native
// snapshot, its path and bytes explicitly belong to one saved account.
type GeminiHandoffConstraint struct {
	plan      *GeminiLaunchPlan
	targetDir string
	state     switchState
}

func (g *GeminiHandoffConstraint) String() string   { return "<Gemini handoff constraint>" }
func (g *GeminiHandoffConstraint) GoString() string { return g.String() }

func (p *GeminiLaunchPlan) PrepareHandoff(v *Vault, fileSet AuthFileSet, target string) (*GeminiHandoffConstraint, error) {
	if p == nil || p.authType != "oauth-personal" {
		return nil, fmt.Errorf("a running Gemini process cannot replace its API-key environment; restart with the selected account")
	}
	if err := p.source.checkSelection(fileSet); err != nil {
		return nil, err
	}
	if err := p.checkPolicies(); err != nil {
		return nil, err
	}
	dir, err := v.safeProfileDir("gemini", target)
	if err != nil {
		return nil, err
	}
	state, err := readSwitchStateLimited(fileSet, dir, MaxDiscoveryFileBytes)
	if err != nil {
		return nil, err
	}
	constraint := &GeminiHandoffConstraint{plan: p, targetDir: dir, state: state}
	if err := constraint.checkEnvironment(fileSet, state); err != nil {
		return nil, err
	}
	return constraint, nil
}

func (g *GeminiHandoffConstraint) checkIncoming(fileSet AuthFileSet, targetDir string, state switchState) error {
	if g == nil || g.plan == nil || targetDir != g.targetDir || !sameSwitchFiles(g.state.files, state.files) {
		return fmt.Errorf("saved Gemini handoff target changed after environment compatibility was checked")
	}
	if err := g.plan.source.checkSelection(fileSet); err != nil {
		return err
	}
	if err := g.plan.checkPolicies(); err != nil {
		return err
	}
	return g.checkEnvironment(fileSet, state)
}

func (g *GeminiHandoffConstraint) checkEnvironment(fileSet AuthFileSet, state switchState) error {
	env, mode, err := geminiLaunchEnvironment(fileSet, state)
	if err != nil {
		return err
	}
	if mode != "oauth-personal" || !maps.Equal(env, g.plan.credentialEnv) {
		return fmt.Errorf("selected Gemini account requires a different process authentication environment; restart to use that account")
	}
	return g.plan.checkPolicySelection(state.files["settings.json"], mode)
}

func (g *GeminiHandoffConstraint) checkPrepared(fileSet AuthFileSet, live, incoming switchState) error {
	prepared, err := switchTargetSnapshot(fileSet, live, incoming)
	if err != nil {
		return err
	}
	return g.checkEnvironment(fileSet, prepared.state)
}

// CheckInstalled checks the native generation immediately before an in-session
// authentication command, and again after it completes. The caller supplies
// the exact Switch result or confirmed renewed grant; this never adopts an
// unrelated native login merely because the fixed environment is compatible.
func (g *GeminiHandoffConstraint) CheckInstalled(fileSet AuthFileSet, expected *AccountIdentity) error {
	if g == nil || g.plan == nil || expected == nil {
		return fmt.Errorf("gemini handoff has no captured installed login")
	}
	if err := g.plan.checkPolicies(); err != nil {
		return err
	}
	live, err := CaptureLiveAuth(fileSet)
	if err != nil {
		return err
	}
	if !expected.SameCredential(accountIdentity(live.state)) {
		return fmt.Errorf("native Gemini handoff login changed before it could be used")
	}
	if err := g.checkEnvironment(fileSet, live.state); err != nil {
		return err
	}
	return live.CheckUnchanged(fileSet)
}

// Native Gemini settings and dotenv mix account selection with machine-local
// preferences. When a document exists locally, move only its account fields.
// A fresh installation can use the saved document unchanged.
func mergeGeminiAccountSettings(live, saved []byte) ([]byte, error) {
	read := func(data []byte) (map[string]any, error) {
		if data == nil {
			return map[string]any{}, nil
		}
		if _, err := GeminiSelectedAuthType(data); err != nil {
			return nil, err
		}
		var fields map[string]any
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		if err := decoder.Decode(&fields); err != nil {
			return nil, err
		}
		if fields == nil {
			return nil, fmt.Errorf("Gemini settings must be a JSON object")
		}
		return fields, nil
	}
	local, err := read(live)
	if err != nil {
		return nil, err
	}
	incoming, err := read(saved)
	if err != nil {
		return nil, err
	}
	if live == nil || bytes.Equal(live, saved) {
		return saved, nil
	}
	transfer := func(to, from map[string]any, keys ...string) {
		for _, key := range keys {
			if value, ok := from[key]; ok {
				to[key] = value
			} else {
				delete(to, key)
			}
		}
	}
	transfer(local, incoming, "selectedAuthType", "oauth", "credentials", "googleOAuth",
		"access_token", "accessToken", "refresh_token", "refreshToken", "id_token", "idToken",
		"token_type", "scope", "client_id", "client_secret", "apiKey", "api_key", "OPENAI_API_KEY",
		"account_id", "accountId", "email", "projectId", "project", "quota_project_id")
	transfer(local, incoming, GeminiExpiryKeys...)
	// A saved model is an explicit profile choice, including when two
	// profiles share a credential. An account without one keeps the local model.
	if model, ok := incoming["model"]; ok {
		local["model"] = model
	}
	security, _ := local["security"].(map[string]any)
	if security == nil {
		security = make(map[string]any)
	}
	auth, _ := security["auth"].(map[string]any)
	if auth == nil {
		auth = make(map[string]any)
	}
	savedSecurity, _ := incoming["security"].(map[string]any)
	savedAuth, _ := savedSecurity["auth"].(map[string]any)
	transfer(auth, savedAuth, "selectedType", "useExternal")
	if len(auth) > 0 {
		security["auth"] = auth
	} else {
		delete(security, "auth")
	}
	if len(security) > 0 {
		local["security"] = security
	} else {
		delete(local, "security")
	}
	if len(local) == 0 && saved == nil {
		return nil, nil
	}
	if saved != nil && reflect.DeepEqual(local, incoming) {
		return saved, nil
	}
	before, _ := read(live)
	if reflect.DeepEqual(local, before) {
		return live, nil
	}
	return json.MarshalIndent(local, "", "  ")
}

// The enforced method is machine policy. Check it against the full prepared
// selection, even when a legacy account infers its method from dotenv.
func checkGeminiEnforcedAuth(files map[string][]byte) error {
	settings := files["settings.json"]
	if settings == nil {
		return nil
	}
	var policy struct {
		Security struct {
			Auth struct {
				EnforcedType json.RawMessage
			}
		}
	}
	if err := json.Unmarshal(settings, &policy); err != nil {
		return err
	}
	raw := policy.Security.Auth.EnforcedType
	if raw == nil {
		return nil
	}
	var required string
	if err := json.Unmarshal(raw, &required); err != nil || required == "" {
		return fmt.Errorf("Gemini enforced auth type must be a nonempty string")
	}
	selected, err := GeminiEffectiveAuthType(settings, files[".env"])
	if err != nil {
		return err
	}
	if selected == "" {
		selected = "oauth-personal"
	}
	if required != selected {
		return fmt.Errorf("target conflicts with local Gemini enforced auth type")
	}
	return nil
}

// GeminiEffectiveAuthType resolves the method selected by captured native
// files. An explicit setting takes priority. Without one, the loaded dotenv
// can select GCA, Vertex or an API key. Empty means a legacy, unconfigured
// selection. Never use the invoking process's credentials to resolve a vault.
func GeminiEffectiveAuthType(settings, dotenv []byte) (string, error) {
	selected, err := GeminiSelectedAuthType(settings)
	if err != nil || selected != "" {
		return selected, err
	}
	env, err := ParseGeminiEnv(dotenv)
	if err != nil {
		return "", err
	}
	switch {
	case env["GOOGLE_GENAI_USE_GCA"] == "true":
		return "oauth-personal", nil
	case env["GOOGLE_GENAI_USE_VERTEXAI"] == "true":
		return "vertex-ai", nil
	case env["GEMINI_API_KEY"] != "" || env["GOOGLE_API_KEY"] != "":
		return "gemini-api-key", nil
	case env["GOOGLE_APPLICATION_CREDENTIALS"] != "" || env["CLOUDSDK_CONFIG"] != "",
		(env["GOOGLE_CLOUD_PROJECT"] != "" || env["GOOGLE_CLOUD_PROJECT_ID"] != "") && env["GOOGLE_CLOUD_LOCATION"] != "":
		return "vertex-ai", nil
	default:
		return "", nil
	}
}

func geminiAccountEnv(key string) bool {
	switch key {
	case "GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_GENAI_USE_GCA",
		"GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG", "GOOGLE_CLOUD_PROJECT",
		"GOOGLE_CLOUD_PROJECT_ID", "GCLOUD_PROJECT", "CLOUDSDK_CORE_PROJECT",
		"GOOGLE_CLOUD_QUOTA_PROJECT", "GOOGLE_CLOUD_LOCATION", "GOOGLE_GEMINI_BASE_URL",
		"GOOGLE_VERTEX_BASE_URL", "CODE_ASSIST_ENDPOINT", "GOOGLE_CLOUD_ACCESS_TOKEN",
		"GEMINI_CLI_CUSTOM_HEADERS", "GEMINI_API_KEY_AUTH_MECHANISM", "GEMINI_FORCE_ENCRYPTED_FILE_STORAGE",
		"CLOUD_SHELL", "GEMINI_CLI_USE_COMPUTE_ADC":
		return true
	default:
		return false
	}
}

func mergeGeminiAccountEnv(live, saved []byte) ([]byte, error) {
	for _, data := range [][]byte{live, saved} {
		if _, err := ParseGeminiEnv(data); err != nil {
			return nil, err
		}
	}
	if live == nil || bytes.Equal(live, saved) {
		return saved, nil
	}
	// The shared parser validated assignments and quoting. Filter original
	// lines so comments, export syntax, whitespace and local values survive.
	filter := func(data []byte, account bool) []byte {
		var kept bytes.Buffer
		for line := range strings.SplitAfterSeq(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			key, _, assignment := strings.Cut(strings.TrimPrefix(trimmed, "export "), "=")
			isAccount := !strings.HasPrefix(trimmed, "#") && assignment && geminiAccountEnv(strings.TrimSpace(key))
			if isAccount == account {
				kept.WriteString(line)
			}
		}
		return kept.Bytes()
	}
	settings := filter(live, false)
	account := filter(saved, true)
	if len(settings) == 0 && len(account) == 0 {
		return nil, nil
	}
	if len(settings) > 0 && len(account) > 0 && settings[len(settings)-1] != '\n' {
		settings = append(settings, '\n')
	}
	return append(settings, account...), nil
}

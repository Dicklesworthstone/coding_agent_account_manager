package authfile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
)

// ActivationStatus separates the account last selected by CAAM from an
// observation of the native credential now on disk or in the keychain. Neither
// field establishes which credential an already-running process holds.
type ActivationStatus struct {
	Profile     string    `json:"profile"`
	ActivatedAt time.Time `json:"activated_at"`
	State       string    `json:"state"` // matched, drifted, missing, or unknown
}

// AgyAuthStatus is a passive observation of Antigravity's selected native
// credential. Identity is local credential metadata, not an online verification.
// MatchingProfiles is populated when several saved labels are indistinguishable.
type AgyAuthStatus struct {
	LoggedIn         bool               `json:"logged_in"`
	ActiveProfile    string             `json:"active_profile,omitempty"`
	MatchBasis       string             `json:"match_basis,omitempty"`
	MatchingProfiles []string           `json:"matching_profiles,omitempty"`
	Identity         *identity.Identity `json:"identity,omitempty"`
	Activation       *ActivationStatus  `json:"activation,omitempty"`
	ActivationError  string             `json:"activation_error,omitempty"`
	credential       []byte
}

// Credential returns the same captured generation used for attribution. It is
// intended for local expiry parsing only; callers must never log these bytes.
func (s *AgyAuthStatus) Credential() []byte { return bytes.Clone(s.credential) }

func (s *AgyAuthStatus) String() string   { return "<Antigravity authentication status>" }
func (s *AgyAuthStatus) GoString() string { return s.String() }

type agyObservedAccount struct {
	Method     string `json:"method"`
	Credential string `json:"credential"`
	Email      string `json:"email,omitempty"`
	Subject    string `json:"subject,omitempty"`
}

func (a agyObservedAccount) conflicts(b agyObservedAccount) bool {
	return a.Method != b.Method ||
		a.Email != "" && b.Email != "" && !strings.EqualFold(a.Email, b.Email) ||
		a.Subject != "" && b.Subject != "" && a.Subject != b.Subject
}

func (a agyObservedAccount) sameCredential(b agyObservedAccount) bool {
	return !a.conflicts(b) && a.Credential != "" && a.Credential == b.Credential
}

func (a agyObservedAccount) sameIdentity(b agyObservedAccount) bool {
	return !a.conflicts(b) && (a.Subject != "" && a.Subject == b.Subject ||
		a.Email != "" && b.Email != "" && strings.EqualFold(a.Email, b.Email))
}

// agyStatusAccount uses the native token selector, then compares all supported
// aliases rather than silently choosing one of two contradictory credentials.
// This observation is deliberately separate from mutation authorization: an
// email carried by the native document is useful for status after renewal, but
// cannot authorize overwriting a named snapshot.
func agyStatusAccount(data []byte) (agyObservedAccount, error) {
	var account agyObservedAccount
	if err := ValidateCredentialData("agy", agyTokenFile, data); err != nil {
		return account, err
	}
	trimmed := bytes.TrimSpace(data)
	if trimmed[0] != '{' {
		account.Method, account.Credential = "opaque", hashBytes(trimmed)
		return account, nil
	}
	root, err := discoveryObject(data)
	if err != nil {
		return account, err
	}
	account.Method, err = codexCredentialAliases(root, true, "auth_method")
	if err != nil {
		return account, fmt.Errorf("invalid Antigravity authentication method")
	}
	if account.Method == "" {
		account.Method = "oauth"
	}
	grant := root
	if raw := bytes.TrimSpace(root["token"]); len(raw) > 0 && raw[0] == '{' {
		grant, err = discoveryObject(raw)
		if err != nil {
			return account, fmt.Errorf("invalid Antigravity token object")
		}
	}
	access, err := codexCredentialAliases(grant, true, "access_token", "accessToken", "token")
	if err != nil || access == "" {
		return account, fmt.Errorf("invalid or conflicting Antigravity access credentials")
	}
	if raw := bytes.TrimSpace(root["token"]); len(raw) > 0 && raw[0] == '{' {
		top, err := codexCredentialAliases(root, true, "access_token", "accessToken")
		if err != nil || top != "" && top != access {
			return account, fmt.Errorf("conflicting Antigravity access credentials")
		}
	}
	refresh, err := codexCredentialAliases(grant, true, "refresh_token", "refreshToken")
	if err != nil {
		return account, fmt.Errorf("invalid or conflicting Antigravity refresh credentials")
	}
	account.Email, err = codexCredentialAliases(root, true, "id_token_email")
	if err != nil {
		return account, fmt.Errorf("invalid Antigravity account identity")
	}
	idToken, err := codexCredentialAliases(grant, true, "id_token", "idToken")
	if err != nil {
		return account, fmt.Errorf("invalid or conflicting Antigravity identity credentials")
	}
	for i, token := range []string{access, idToken} {
		if token == "" {
			continue
		}
		parts := strings.Split(token, ".")
		if len(parts) != 3 {
			if i == 0 {
				continue // Opaque access tokens are normal for Google OAuth.
			}
			return account, fmt.Errorf("invalid Antigravity identity token")
		}
		header, headerErr := decodeBase64Segment(parts[0])
		if headerErr == nil {
			_, headerErr = discoveryObject(header)
		}
		if headerErr != nil {
			if i == 0 {
				continue // Dots alone do not make an opaque access token a JWT.
			}
			return account, fmt.Errorf("invalid Antigravity identity token")
		}
		body, err := decodeBase64Segment(parts[1])
		if err != nil {
			return account, fmt.Errorf("invalid Antigravity token identity claims")
		}
		claims, err := discoveryObject(body)
		if err != nil {
			return account, fmt.Errorf("invalid Antigravity token identity claims")
		}
		email, emailErr := codexCredentialAliases(claims, true, "email")
		subject, subjectErr := codexCredentialAliases(claims, true, "sub")
		if emailErr != nil || subjectErr != nil ||
			account.Email != "" && email != "" && !strings.EqualFold(account.Email, email) ||
			account.Subject != "" && subject != "" && account.Subject != subject {
			return account, fmt.Errorf("conflicting Antigravity account identity")
		}
		if account.Email == "" {
			account.Email = email
		}
		if account.Subject == "" {
			account.Subject = subject
		}
	}
	account.Credential = accountIdentityDigest(account.Method, access, refresh)
	return account, nil
}

// agyObservationSet excludes the shared Google account/cache files. They may
// belong to Gemini and cannot choose Antigravity's active account.
func agyObservationSet(fileSet AuthFileSet) (AuthFileSet, error) {
	if fileSet.Tool != "agy" {
		return AuthFileSet{}, fmt.Errorf("Antigravity observation requires the agy provider")
	}
	var selected []AuthFileSpec
	for _, spec := range fileSet.Files {
		if filepath.Base(spec.Path) == agyTokenFile {
			spec.Required = true
			selected = append(selected, spec)
		}
	}
	if len(selected) != 1 {
		return AuthFileSet{}, fmt.Errorf("Antigravity observation requires one native credential source")
	}
	return AuthFileSet{Tool: "agy", Files: selected}, nil
}

// ObserveAgyAuth reads the authoritative keychain or file, matches saved
// credentials before falling back to unambiguous native identity, and reports
// the last successful CAAM selection separately. It never creates a keychain
// mirror, changes health, contacts a provider, or initializes the vault.
func (v *Vault) ObserveAgyAuth(fileSet AuthFileSet) (*AgyAuthStatus, error) {
	status := &AgyAuthStatus{}
	selected, err := agyObservationSet(fileSet)
	if err != nil {
		return status, err
	}
	record, recordCheck, err := v.readAgyActivation(selected)
	if err != nil {
		status.ActivationError = err.Error()
	} else if record != nil {
		status.Activation = &ActivationStatus{Profile: record.Profile, ActivatedAt: record.ActivatedAt, State: "unknown"}
	}
	live, err := readSwitchStateLimited(selected, "", MaxDiscoveryFileBytes)
	if err != nil {
		return status, err
	}
	data, present := live.files[agyTokenFile]
	if !present {
		if status.Activation != nil {
			status.Activation.State = "missing"
		}
		return status, nil
	}
	account, err := agyStatusAccount(data)
	if err != nil {
		return status, err
	}
	status.LoggedIn, status.credential = true, bytes.Clone(data)
	if account.Email != "" || account.Subject != "" {
		status.Identity = &identity.Identity{Provider: "agy", Email: account.Email, AccountID: account.Subject}
	}
	if status.Activation != nil {
		observed := account.digested()
		switch {
		case observed.Email != "" && record.Account.Email != "" && observed.Email != record.Account.Email,
			observed.Subject != "" && record.Account.Subject != "" && observed.Subject != record.Account.Subject:
			status.Activation.State = "drifted"
		case observed.sameCredential(record.Account), observed.sameIdentity(record.Account):
			status.Activation.State = "matched"
		}
	}
	profiles, err := v.List("agy")
	if err != nil {
		return status, err
	}
	var exact, byIdentity, systemExact, systemIdentity []string
	matched := make(map[string][]byte)
	for _, name := range profiles {
		dir, err := v.safeProfileDir("agy", name)
		if err != nil {
			continue
		}
		saved, err := readSwitchStateLimited(selected, dir, MaxDiscoveryFileBytes)
		if err != nil {
			continue
		}
		candidate, err := agyStatusAccount(saved.files[agyTokenFile])
		if err != nil {
			continue
		}
		isExact := account.sameCredential(candidate)
		if !isExact && !account.sameIdentity(candidate) {
			continue
		}
		matched[name] = saved.files[agyTokenFile]
		switch {
		case isExact && !IsSystemProfile(name):
			exact = append(exact, name)
		case !IsSystemProfile(name):
			byIdentity = append(byIdentity, name)
		case isExact:
			systemExact = append(systemExact, name)
		default:
			systemIdentity = append(systemIdentity, name)
		}
	}
	for i, matches := range [][]string{exact, byIdentity, systemExact, systemIdentity} {
		if len(matches) == 0 {
			continue
		}
		if len(matches) == 1 {
			status.ActiveProfile = matches[0]
		} else {
			status.MatchingProfiles = matches
		}
		status.MatchBasis = "credential"
		if i%2 == 1 {
			status.MatchBasis = "identity"
		}
		break
	}
	// A native writer or another CAAM process may run while profiles are read.
	// Do not return an attribution assembled from different generations.
	current, err := readSwitchStateLimited(selected, "", MaxDiscoveryFileBytes)
	if err != nil || !bytes.Equal(data, current.files[agyTokenFile]) {
		return &AgyAuthStatus{}, fmt.Errorf("live Antigravity credential changed during status; retry")
	}
	for name, captured := range matched {
		dir, err := v.safeProfileDir("agy", name)
		if err != nil {
			return &AgyAuthStatus{}, err
		}
		current, err := readSwitchStateLimited(selected, dir, MaxDiscoveryFileBytes)
		if err != nil || !bytes.Equal(captured, current.files[agyTokenFile]) {
			return &AgyAuthStatus{}, fmt.Errorf("saved Antigravity credential changed during status; retry")
		}
	}
	currentProfiles, err := v.List("agy")
	if err != nil || !slices.Equal(profiles, currentProfiles) {
		return &AgyAuthStatus{}, fmt.Errorf("saved Antigravity inventory changed during status; retry")
	}
	if recordCheck != nil {
		if err := recordCheck(); err != nil {
			status.Activation = nil
			status.ActivationError = "last Antigravity activation changed during status; retry"
		}
	}
	return status, nil
}

type agyActivationRecord struct {
	Version     int                `json:"version"`
	Profile     string             `json:"profile"`
	ActivatedAt time.Time          `json:"activated_at"`
	Account     agyObservedAccount `json:"account"`
}

// Digests retain the selection even if its saved label is later replaced,
// without storing another copy of credentials or display identity.
func (a agyObservedAccount) digested() agyObservedAccount {
	if a.Email != "" {
		a.Email = accountIdentityDigest(strings.ToLower(a.Email))
	}
	if a.Subject != "" {
		a.Subject = accountIdentityDigest(a.Subject)
	}
	return a
}

func (v *Vault) agyActivationPath(fileSet AuthFileSet) (string, error) {
	selected, err := agyObservationSet(fileSet)
	if err != nil {
		return "", err
	}
	path, err := filepath.Abs(selected.Files[0].Path)
	if err != nil {
		return "", err
	}
	// An explicit home or a disabled keychain is a different native authority.
	source := accountIdentityDigest(filepath.Clean(path), agyKeychainPath(selected))
	return filepath.Join(v.basePath, ".caam-activation-agy-"+source+".json"), nil
}

func (v *Vault) readAgyActivation(fileSet AuthFileSet) (*agyActivationRecord, func() error, error) {
	path, err := v.agyActivationPath(fileSet)
	if err != nil {
		return nil, nil, err
	}
	data, check, err := CaptureIsolatedFile(path, 16<<10)
	if err != nil || data == nil {
		return nil, check, err
	}
	var record agyActivationRecord
	if json.Unmarshal(data, &record) != nil || record.Version != 1 || record.ActivatedAt.IsZero() ||
		record.Account.Method == "" || len(record.Account.Credential) != 64 {
		return nil, nil, fmt.Errorf("invalid last Antigravity activation record")
	}
	name, err := validateVaultSegment("profile", record.Profile)
	if err != nil || name != record.Profile {
		return nil, nil, fmt.Errorf("invalid last Antigravity activation profile")
	}
	return &record, check, nil
}

// rememberAgyActivation is called only after a successful Switch, under its
// existing mutation lock. Failure to save diagnostics cannot undo a completed
// account switch; the caller reports it as a warning.
func (v *Vault) rememberAgyActivation(fileSet AuthFileSet, profile string, state switchState) error {
	account, err := agyStatusAccount(state.files[agyTokenFile])
	if err != nil {
		return err
	}
	path, err := v.agyActivationPath(fileSet)
	if err != nil {
		return err
	}
	_, check, err := CaptureIsolatedFile(path, 16<<10)
	if err != nil {
		return err
	}
	data, err := json.Marshal(agyActivationRecord{Version: 1, Profile: profile, ActivatedAt: time.Now().UTC(), Account: account.digested()})
	if err != nil {
		return err
	}
	return writeSwitchFileWithGuard(path, data, false, check)
}

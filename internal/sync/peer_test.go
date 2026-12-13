package sync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/identity"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/vaulttransfer"
	"golang.org/x/crypto/ssh"
)

// A separate process exercises the OS lock as well as the process-wide mutex.
func TestSyncPeerHelperProcess(t *testing.T) {
	if os.Getenv("CAAM_TEST_SYNC_PEER") != "1" {
		return
	}
	connection := &sshPeerConnection{reader: os.Stdin, writer: os.Stdout, close: os.Stdin.Close}
	_ = ServePeer(context.Background(), connection)
}

type peerObserver func(*peerMessage) error
type observedPeer struct {
	connection              io.ReadWriteCloser
	beforeSend, afterRead   peerObserver
	readBuffer, writeBuffer bytes.Buffer
}

func (p *observedPeer) Read(data []byte) (int, error) {
	if p.readBuffer.Len() == 0 {
		message, err := (&peerStream{connection: p.connection}).receive()
		if err != nil {
			return 0, err
		}
		if p.afterRead != nil {
			if err := p.afterRead(&message); err != nil {
				_ = p.connection.Close()
				return 0, err
			}
		}
		encoded, err := json.Marshal(message)
		if err != nil {
			return 0, err
		}
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(encoded)))
		p.readBuffer.Write(size[:])
		p.readBuffer.Write(encoded)
	}
	return p.readBuffer.Read(data)
}
func (p *observedPeer) Write(data []byte) (int, error) {
	p.writeBuffer.Write(data)
	for p.writeBuffer.Len() >= 8 {
		length := binary.BigEndian.Uint64(p.writeBuffer.Bytes()[:8])
		if length > peerMaxFrameBytes {
			return 0, errors.New("test received oversized frame")
		}
		if uint64(p.writeBuffer.Len()-8) < length {
			break
		}
		p.writeBuffer.Next(8)
		var message peerMessage
		if err := json.Unmarshal(p.writeBuffer.Next(int(length)), &message); err != nil {
			return 0, err
		}
		if p.beforeSend != nil {
			if err := p.beforeSend(&message); err != nil {
				_ = p.connection.Close()
				return 0, err
			}
		}
		if err := (&peerStream{connection: p.connection}).send(message); err != nil {
			return 0, err
		}
	}
	return len(data), nil
}
func (p *observedPeer) Close() error { return p.connection.Close() }
func peerProcessDial(t *testing.T, beforeSend, afterRead peerObserver) func(context.Context, *SSHClient) (io.ReadWriteCloser, error) {
	t.Helper()
	return func(parent context.Context, _ *SSHClient) (io.ReadWriteCloser, error) {
		executable, err := os.Executable()
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(parent, 20*time.Second)
		command := exec.CommandContext(ctx, executable, "-test.run=^TestSyncPeerHelperProcess$")
		command.Env = append(os.Environ(), "CAAM_TEST_SYNC_PEER=1")
		command.Stderr = io.Discard
		input, err := command.StdinPipe()
		if err != nil {
			cancel()
			return nil, err
		}
		output, err := command.StdoutPipe()
		if err != nil {
			cancel()
			return nil, err
		}
		if err := command.Start(); err != nil {
			cancel()
			return nil, err
		}
		connection := &sshPeerConnection{reader: output, writer: input, close: func() error { err := command.Wait(); cancel(); return err }}
		t.Cleanup(func() { _ = connection.Close() })
		return &observedPeer{connection: connection, beforeSend: beforeSend, afterRead: afterRead}, nil
	}
}
func peerGrant(label string, expiry time.Time) []byte {
	if expiry.IsZero() {
		return []byte(fmt.Sprintf(`{"claudeAiOauth":{"accessToken":"synthetic-%s-access","refreshToken":"synthetic-%s-refresh"}}`, label, label))
	}
	return []byte(fmt.Sprintf(`{"claudeAiOauth":{"accessToken":"synthetic-%s-access","refreshToken":"synthetic-%s-refresh","expiresAt":%d}}`, label, label, expiry.UnixMilli()))
}
func writePeerProfile(t *testing.T, vault, profile string, credentials []byte, org, proofFile string) string {
	t.Helper()
	dir := filepath.Join(vault, "claude", profile)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".credentials.json"), credentials, 0600); err != nil {
		t.Fatal(err)
	}
	meta := map[string]any{"tool": "claude", "profile": profile, "description": "operator label", "tags": []string{"work"}, "identity": "stale@example.invalid", "identity_keys": []string{"uuid:stale", "org:stale"}}
	if proofFile != "" {
		fingerprint, err := identity.ClaudeCredentialFingerprint(credentials)
		if err != nil {
			t.Fatal(err)
		}
		binding := &identity.ClaudeIdentityBinding{Identity: identity.Identity{Provider: "claude", AccountID: "shared-account", OrganizationID: org, Email: "shared@example.invalid", Organization: org, Verified: true}, CredentialFingerprint: fingerprint, VerifiedAt: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)}
		if proofFile == "meta.json" {
			meta["claude_identity"] = binding
		} else {
			data, _ := json.Marshal(map[string]any{"claude_identity": binding})
			if err := os.WriteFile(filepath.Join(dir, proofFile), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	data, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	settings := []byte(`{"theme":"dark","projects":{"/project":{"trusted":true}},"oauthAccount":{"accountUuid":"shared-account","organizationUuid":"wrong-org","emailAddress":"shared@example.invalid"}}`)
	if err := os.WriteFile(filepath.Join(dir, ".claude.json"), settings, 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}
func runPeerSync(t *testing.T, local, remote string, mode SyncMode, beforeSend, afterRead peerObserver) (*SyncResult, error) {
	t.Helper()
	syncer := &Syncer{vaultPath: local, remoteVaultPath: remote, policy: NewPolicyResolver(map[string]string{"claude": string(mode)}, nil), peerDial: peerProcessDial(t, beforeSend, afterRead)}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result, err := syncer.syncProfileOperation(ctx, nil, NewMachine("peer", "localhost"), ProfileRef{Provider: "claude", Profile: "work"})
	if err == nil && result != nil {
		err = result.Error
	}
	return result, err
}
func capturePeerProfile(t *testing.T, path string) *vaulttransfer.Snapshot {
	t.Helper()
	snapshot, err := vaulttransfer.Capture(path)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func geminiPeerGrant(label, family string, expiry time.Time) string {
	grant := map[string]any{"access_token": "synthetic-" + label + "-access"}
	if family != "" {
		grant["refresh_token"] = "synthetic-" + family + "-refresh"
	}
	if !expiry.IsZero() {
		grant["expiry_date"] = expiry.UnixMilli()
	}
	data, _ := json.Marshal(grant)
	return string(data)
}

func writeGeminiPeerProfile(t *testing.T, vault string, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(vault, "gemini", "work")
	for name, contents := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runGeminiPeerSync(t *testing.T, local, remote string, beforeSend, afterRead peerObserver) (*SyncResult, error) {
	t.Helper()
	syncer := &Syncer{vaultPath: local, remoteVaultPath: remote, policy: NewPolicyResolver(nil, nil), peerDial: peerProcessDial(t, beforeSend, afterRead)}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result, err := syncer.syncProfileOperation(ctx, nil, NewMachine("peer", "localhost"), ProfileRef{Provider: "gemini", Profile: "work"})
	if err == nil && result != nil {
		err = result.Error
	}
	return result, err
}

func TestGuardedGeminiSyncUsesSelectedNativeFreshness(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		t.Run(string(direction), func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			sourceVault, destinationVault := local, remote
			if direction == SyncPull {
				sourceVault, destinationVault = remote, local
			}
			base := time.Now().Add(time.Hour)
			source := writeGeminiPeerProfile(t, sourceVault, map[string]string{
				"oauth_creds.json": geminiPeerGrant("new", "family", base.Add(time.Hour)),
				"settings.json":    geminiPeerGrant("ignored-settings", "other-family", base.Add(24*time.Hour)),
				"meta.json":        `{"description":"new operator label"}`,
			})
			destination := writeGeminiPeerProfile(t, destinationVault, map[string]string{
				"oauth_creds.json":       geminiPeerGrant("old", "family", base),
				"oauth_credentials.json": geminiPeerGrant("ignored-legacy", "other-family", base.Add(48*time.Hour)),
				"settings.json":          `{"theme":"old"}`,
				"meta.json":              `{"description":"old operator label"}`,
				"nested/prior.json":      `{"preserve":"complete predecessor"}`,
			})
			// Legacy sync compared local filesystem timestamps for remote
			// paths. Make those timestamps disagree with native token expiry.
			for vault, stamp := range map[string]time.Time{local: base.Add(72 * time.Hour), remote: base.Add(-72 * time.Hour)} {
				if err := os.Chtimes(filepath.Join(vault, "gemini", "work", "settings.json"), stamp, stamp); err != nil {
					t.Fatal(err)
				}
			}
			previous, outgoing := capturePeerProfile(t, destination), capturePeerProfile(t, source)
			result, err := runGeminiPeerSync(t, local, remote, nil, nil)
			if err != nil || result == nil || !result.Success || result.Operation.Direction != direction {
				t.Fatalf("native Gemini freshness did not choose %s: result=%+v error=%v", direction, result, err)
			}
			if capturePeerProfile(t, destination).Digest() != outgoing.Digest() {
				t.Fatal("publication did not install the complete selected source generation")
			}
			if result.RecoveryPath == "" || previous.CheckAt(result.RecoveryPath) != nil {
				t.Fatal("publication did not retain the complete previous profile")
			}
			if err := outgoing.Check(); err != nil {
				t.Fatalf("replication changed its source profile: %v", err)
			}
		})
	}
}

func TestGuardedGeminiSyncCopiesFirstSelfContainedLogin(t *testing.T) {
	for _, mode := range []string{"native OAuth", "legacy OAuth", "refresh-only OAuth", "API key"} {
		for _, direction := range []SyncDirection{SyncPush, SyncPull} {
			t.Run(mode+"/"+string(direction), func(t *testing.T) {
				local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
				sourceVault, destinationVault := local, remote
				if direction == SyncPull {
					sourceVault, destinationVault = remote, local
				}
				files := map[string]string{"oauth_creds.json": geminiPeerGrant("first", "family", time.Time{}), "meta.json": `{"description":"first login"}`}
				switch mode {
				case "legacy OAuth":
					files = map[string]string{"oauth_credentials.json": geminiPeerGrant("legacy", "family", time.Time{})}
				case "refresh-only OAuth":
					files = map[string]string{"oauth_creds.json": `{"client_id":"synthetic-client","client_secret":"synthetic-secret","refresh_token":"synthetic-refresh"}`}
				case "API key":
					files = map[string]string{".env": "GEMINI_API_KEY=synthetic-selected-key\n", "oauth_creds.json": "malformed ignored OAuth cache"}
				}
				source := capturePeerProfile(t, writeGeminiPeerProfile(t, sourceVault, files))
				result, err := runGeminiPeerSync(t, local, remote, nil, nil)
				if err != nil || result == nil || !result.Success || result.Operation.Direction != direction {
					t.Fatalf("first selected login did not transfer: result=%+v error=%v", result, err)
				}
				destination := filepath.Join(destinationVault, "gemini", "work")
				if source.Digest() != capturePeerProfile(t, destination).Digest() || source.Check() != nil {
					t.Fatal("first transfer changed or incompletely copied the selected source")
				}
				fileSet, ok := authfile.GetAuthFileSet("gemini")
				if !ok || authfile.NewVault(destinationVault).ValidateProfileForSelection(fileSet, "work") != nil {
					t.Fatal("transferred login is not eligible for native selection")
				}
			})
		}
	}
}

func TestGuardedGeminiSyncPreservesEqualUnknownAndConflictingProfiles(t *testing.T) {
	base := time.Now().Add(time.Hour)
	for _, scenario := range []string{"equal expiry", "unknown expiry", "selected API key", "different refresh family", "different API key", "different method"} {
		t.Run(scenario, func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			left := map[string]string{"oauth_creds.json": geminiPeerGrant("local", "family", base)}
			right := map[string]string{"oauth_creds.json": geminiPeerGrant("remote", "family", base)}
			conflict := false
			switch scenario {
			case "unknown expiry":
				right["oauth_creds.json"] = geminiPeerGrant("remote", "family", time.Time{})
			case "selected API key":
				left[".env"], right[".env"] = "GEMINI_API_KEY=synthetic-same-key\n", "GEMINI_API_KEY=synthetic-same-key\n"
				right["oauth_creds.json"] = geminiPeerGrant("ignored", "different", base.Add(time.Hour))
			case "different refresh family":
				right["oauth_creds.json"] = geminiPeerGrant("remote", "different", base.Add(time.Hour))
				conflict = true
			case "different API key":
				left[".env"], right[".env"] = "GEMINI_API_KEY=synthetic-first-key\n", "GEMINI_API_KEY=synthetic-second-key\n"
				conflict = true
			case "different method":
				right[".env"] = "GEMINI_API_KEY=synthetic-selected-key\n"
				conflict = true
			}
			leftBefore := capturePeerProfile(t, writeGeminiPeerProfile(t, local, left))
			rightBefore := capturePeerProfile(t, writeGeminiPeerProfile(t, remote, right))
			result, err := runGeminiPeerSync(t, local, remote, nil, nil)
			if (err != nil) != conflict {
				t.Fatalf("sync error = %v, want ownership conflict %v", err, conflict)
			}
			if !conflict && (result == nil || !result.Success || result.Operation.Direction != SyncSkip) {
				t.Fatalf("unorderable selected credentials were not skipped: %+v", result)
			}
			if leftBefore.Check() != nil || rightBefore.Check() != nil {
				t.Fatal("unorderable or conflicting credentials changed an existing profile")
			}
		})
	}
}

func TestGuardedGeminiSyncRejectsUncapturedVertexCredential(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		t.Run(string(direction), func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			sourceVault, destinationVault := local, remote
			if direction == SyncPull {
				sourceVault, destinationVault = remote, local
			}
			source := capturePeerProfile(t, writeGeminiPeerProfile(t, sourceVault, map[string]string{
				".env": "GOOGLE_GENAI_USE_VERTEXAI=true\n", "oauth_creds.json": geminiPeerGrant("ignored", "family", time.Now().Add(time.Hour)),
			}))
			if _, err := runGeminiPeerSync(t, local, remote, nil, nil); err == nil {
				t.Fatal("sync treated an ignored OAuth cache as the selected Vertex credential")
			}
			if source.Check() != nil || capturePeerProfile(t, filepath.Join(destinationVault, "gemini", "work")).Exists() {
				t.Fatal("rejected Vertex replication changed a source or created a destination")
			}
		})
	}
}

func TestGuardedGeminiSyncRejectsNativeSourceOverrides(t *testing.T) {
	for _, override := range []string{"direct token", "encrypted store", "external setting", "enforced method"} {
		for _, direction := range []SyncDirection{SyncPush, SyncPull} {
			t.Run(override+"/"+string(direction), func(t *testing.T) {
				local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
				sourceVault, destinationVault := local, remote
				if direction == SyncPull {
					sourceVault, destinationVault = remote, local
				}
				base := time.Now().Add(time.Hour)
				files := map[string]string{"oauth_creds.json": geminiPeerGrant("new", "family", base.Add(time.Hour)), "settings.json": `{"security":{"auth":{"selectedType":"oauth-personal"}}}`}
				switch override {
				case "direct token":
					files[".env"] = "GOOGLE_GENAI_USE_GCA=false\nGOOGLE_CLOUD_ACCESS_TOKEN=synthetic-different-account\n"
				case "encrypted store":
					files[".env"] = "GEMINI_FORCE_ENCRYPTED_FILE_STORAGE=true\n"
				case "external setting":
					files["settings.json"] = `{"security":{"auth":{"selectedType":"oauth-personal","useExternal":true}}}`
				case "enforced method":
					files["settings.json"] = `{"security":{"auth":{"selectedType":"oauth-personal","enforcedType":"gemini-api-key"}}}`
				}
				source := capturePeerProfile(t, writeGeminiPeerProfile(t, sourceVault, files))
				previous := capturePeerProfile(t, writeGeminiPeerProfile(t, destinationVault, map[string]string{"oauth_creds.json": geminiPeerGrant("current", "family", base)}))
				if _, err := runGeminiPeerSync(t, local, remote, nil, nil); err == nil {
					t.Fatal("uncaptured native authentication source was replicated using an ignored cache's ownership")
				}
				if source.Check() != nil || previous.Check() != nil {
					t.Fatal("rejected native authentication route changed an existing profile")
				}
			})
		}
	}
}

func TestGuardedGeminiSyncSourceChangesRestoreCompletePredecessor(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		for _, when := range []int{1, 3} {
			t.Run(fmt.Sprintf("%s/check-%d", direction, when), func(t *testing.T) {
				local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
				sourceVault, destinationVault := local, remote
				if direction == SyncPull {
					sourceVault, destinationVault = remote, local
				}
				base := time.Now().Add(time.Hour)
				writeGeminiPeerProfile(t, sourceVault, map[string]string{"oauth_creds.json": geminiPeerGrant("new", "family", base.Add(time.Hour)), ".env": "GOOGLE_GENAI_USE_GCA=true\n"})
				previous := capturePeerProfile(t, writeGeminiPeerProfile(t, destinationVault, map[string]string{"oauth_creds.json": geminiPeerGrant("old", "family", base), "nested/history.json": `{"retained":"complete"}`}))
				checks := 0
				change := func(message *peerMessage) error {
					if message.Kind == "check_source" {
						checks++
						if checks == when {
							if direction == SyncPush {
								writeGeminiPeerProfile(t, sourceVault, map[string]string{"oauth_creds.json": geminiPeerGrant("independent", "different-family", base.Add(2*time.Hour))})
							} else {
								writeGeminiPeerProfile(t, sourceVault, map[string]string{".env": "GEMINI_API_KEY=synthetic-independent-key\n"})
							}
						}
					}
					return nil
				}
				var send, read peerObserver
				if direction == SyncPush {
					read = change
				} else {
					send = change
				}
				_, err := runGeminiPeerSync(t, local, remote, send, read)
				if err == nil || checks < when {
					t.Fatalf("changed captured Gemini source did not interrupt publication: %v", err)
				}
				if previous.Check() != nil {
					t.Fatal("returned publication failure did not restore the complete previous profile")
				}
			})
		}
	}
}

func TestGuardedGeminiSyncRetainsRecoveryBesideIndependentLogin(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		t.Run(string(direction), func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			sourceVault, destinationVault := local, remote
			if direction == SyncPull {
				sourceVault, destinationVault = remote, local
			}
			base := time.Now().Add(time.Hour)
			writeGeminiPeerProfile(t, sourceVault, map[string]string{"oauth_creds.json": geminiPeerGrant("new", "family", base.Add(time.Hour))})
			destination := writeGeminiPeerProfile(t, destinationVault, map[string]string{"oauth_creds.json": geminiPeerGrant("old", "family", base), "meta.json": `{"description":"previous"}`})
			previous := capturePeerProfile(t, destination)
			independent := geminiPeerGrant("independent", "different-family", base.Add(2*time.Hour))
			checks := 0
			change := func(message *peerMessage) error {
				if message.Kind == "check_source" {
					checks++
					if checks == 3 {
						writeGeminiPeerProfile(t, sourceVault, map[string]string{"oauth_creds.json": independent})
						writeGeminiPeerProfile(t, destinationVault, map[string]string{"oauth_creds.json": independent, "meta.json": `{"description":"independent"}`})
					}
				}
				return nil
			}
			var send, read peerObserver
			if direction == SyncPush {
				read = change
			} else {
				send = change
			}
			result, err := runGeminiPeerSync(t, local, remote, send, read)
			if err == nil || result == nil || result.RecoveryPath == "" || previous.CheckAt(result.RecoveryPath) != nil {
				t.Fatal("failed publication lost the complete predecessor recovery")
			}
			current, readErr := os.ReadFile(filepath.Join(destination, "oauth_creds.json"))
			if readErr != nil || string(current) != independent {
				t.Fatal("rollback replaced the independently updated destination login")
			}
		})
	}
}

func codexPeerGrant(generation, family, workspace string, expiry time.Time) string {
	claims := map[string]any{
		"sub": "synthetic-owner", "generation": generation,
		"https://api.openai.com/auth": map[string]string{"chatgpt_account_id": workspace},
	}
	if !expiry.IsZero() {
		claims["exp"] = expiry.Unix()
	}
	encoded, _ := json.Marshal(claims)
	tokens := map[string]any{"access_token": "e30." + base64.RawURLEncoding.EncodeToString(encoded) + ".synthetic", "account_id": workspace}
	if family != "" {
		tokens["refresh_token"] = "synthetic-" + family + "-refresh"
	}
	data, _ := json.Marshal(map[string]any{"auth_mode": "chatgpt", "tokens": tokens})
	return string(data)
}

func writeCodexPeerProfile(t *testing.T, vault string, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(vault, "codex", "work")
	for name, contents := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runCodexPeerSync(t *testing.T, local, remote string, beforeSend, afterRead peerObserver) (*SyncResult, error) {
	t.Helper()
	syncer := &Syncer{vaultPath: local, remoteVaultPath: remote,
		policy: NewPolicyResolver(map[string]string{"codex": "replicate"}, nil), peerDial: peerProcessDial(t, beforeSend, afterRead)}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result, err := syncer.syncProfileOperation(ctx, nil, NewMachine("peer", "localhost"), ProfileRef{Provider: "codex", Profile: "work"})
	if err == nil && result != nil {
		err = result.Error
	}
	return result, err
}

func TestGuardedCodexSyncUsesSelectedAccessGeneration(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		t.Run(string(direction), func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			sourceVault, destinationVault := local, remote
			if direction == SyncPull {
				sourceVault, destinationVault = remote, local
			}
			base := time.Now().Add(time.Hour).Truncate(time.Second)
			source := writeCodexPeerProfile(t, sourceVault, map[string]string{
				"auth.json":   codexPeerGrant("new", "family", "workspace", base.Add(time.Hour)),
				"config.toml": "cli_auth_credentials_store = \"file\"\n",
				"meta.json":   `{"description":"new operator label"}`,
			})
			var stale map[string]any
			if err := json.Unmarshal([]byte(codexPeerGrant("old", "family", "workspace", base)), &stale); err != nil {
				t.Fatal(err)
			}
			stale["expires_at"] = base.Add(365 * 24 * time.Hour).Unix()
			stale["last_refresh"] = base.Add(365 * 24 * time.Hour).Format(time.RFC3339)
			stale["id_token"] = "unused-root-identity"
			old, _ := json.Marshal(stale)
			destination := writeCodexPeerProfile(t, destinationVault, map[string]string{
				"auth.json": string(old), "meta.json": `{"description":"old label"}`,
				"nested/prior.json": `{"preserve":"complete predecessor"}`,
			})
			for vault, stamp := range map[string]time.Time{sourceVault: base.Add(-72 * time.Hour), destinationVault: base.Add(72 * time.Hour)} {
				if err := os.Chtimes(filepath.Join(vault, "codex", "work", "auth.json"), stamp, stamp); err != nil {
					t.Fatal(err)
				}
			}
			previous, outgoing := capturePeerProfile(t, destination), capturePeerProfile(t, source)
			result, err := runCodexPeerSync(t, local, remote, nil, nil)
			if err != nil || result == nil || !result.Success || result.Operation.Direction != direction {
				t.Fatalf("selected Codex access generation did not choose %s: result=%+v error=%v", direction, result, err)
			}
			if capturePeerProfile(t, destination).Digest() != outgoing.Digest() || outgoing.Check() != nil {
				t.Fatal("publication changed its source or did not install the complete captured generation")
			}
			if result.RecoveryPath == "" || previous.CheckAt(result.RecoveryPath) != nil {
				t.Fatal("publication did not retain the complete previous profile")
			}
		})
	}
}

func TestGuardedCodexSyncCopiesFirstSelectedLogin(t *testing.T) {
	for _, mode := range []string{"OAuth", "API key"} {
		for _, direction := range []SyncDirection{SyncPush, SyncPull} {
			t.Run(mode+"/"+string(direction), func(t *testing.T) {
				local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
				sourceVault, destinationVault := local, remote
				if direction == SyncPull {
					sourceVault, destinationVault = remote, local
				}
				grant := codexPeerGrant("first", "family", "workspace", time.Time{})
				if mode == "API key" {
					grant = `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-selected-key","tokens":"malformed ignored OAuth"}`
				}
				source := capturePeerProfile(t, writeCodexPeerProfile(t, sourceVault, map[string]string{"auth.json": grant, "meta.json": `{"description":"first login"}`}))
				result, err := runCodexPeerSync(t, local, remote, nil, nil)
				if err != nil || result == nil || !result.Success || result.Operation.Direction != direction {
					t.Fatalf("first selected Codex login did not transfer: result=%+v error=%v", result, err)
				}
				if source.Check() != nil || source.Digest() != capturePeerProfile(t, filepath.Join(destinationVault, "codex", "work")).Digest() {
					t.Fatal("first transfer changed or incompletely copied the selected login")
				}
			})
		}
	}
}

func TestGuardedCodexSyncPreservesUnorderedAndConflictingProfiles(t *testing.T) {
	base := time.Now().Add(time.Hour)
	for _, scenario := range []string{"equal expiry", "unknown expiry", "same selected API key", "different refresh family", "different workspace", "different API key", "different method"} {
		t.Run(scenario, func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			left, right := codexPeerGrant("local", "family", "workspace", base), codexPeerGrant("remote", "family", "workspace", base)
			conflict := false
			switch scenario {
			case "unknown expiry":
				right = codexPeerGrant("remote", "family", "workspace", time.Time{})
			case "same selected API key":
				left = `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-same-key","tokens":"ignored local OAuth"}`
				right = `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-same-key","expires_at":4070908800,"tokens":"ignored remote OAuth"}`
			case "different refresh family":
				right, conflict = codexPeerGrant("remote", "rotated", "workspace", base.Add(time.Hour)), true
			case "different workspace":
				right, conflict = codexPeerGrant("remote", "family", "other-workspace", base), true
			case "different API key":
				left = `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-first-key"}`
				right, conflict = `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-second-key"}`, true
			case "different method":
				right, conflict = `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-selected-key"}`, true
			}
			beforeLocal := capturePeerProfile(t, writeCodexPeerProfile(t, local, map[string]string{"auth.json": left}))
			beforeRemote := capturePeerProfile(t, writeCodexPeerProfile(t, remote, map[string]string{"auth.json": right}))
			result, err := runCodexPeerSync(t, local, remote, nil, nil)
			if (err != nil) != conflict {
				t.Fatalf("sync error = %v, want conflict %v", err, conflict)
			}
			if !conflict && (result == nil || !result.Success || result.Operation.Direction != SyncSkip) {
				t.Fatalf("unorderable selected Codex credentials were not skipped: %+v", result)
			}
			if beforeLocal.Check() != nil || beforeRemote.Check() != nil {
				t.Fatal("sync changed an unordered or conflicting profile")
			}
		})
	}
}

func TestGuardedCodexSyncSourceChangesRestoreCompletePredecessor(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		for _, when := range []int{1, 3} {
			t.Run(fmt.Sprintf("%s/check-%d", direction, when), func(t *testing.T) {
				local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
				sourceVault, destinationVault := local, remote
				if direction == SyncPull {
					sourceVault, destinationVault = remote, local
				}
				base := time.Now().Add(time.Hour)
				writeCodexPeerProfile(t, sourceVault, map[string]string{"auth.json": codexPeerGrant("new", "family", "workspace", base.Add(time.Hour)), "config.toml": "cli_auth_credentials_store = \"file\"\n"})
				previous := capturePeerProfile(t, writeCodexPeerProfile(t, destinationVault, map[string]string{"auth.json": codexPeerGrant("old", "family", "workspace", base), "nested/history.json": `{"retained":"complete"}`}))
				checks := 0
				change := func(message *peerMessage) error {
					if message.Kind == "check_source" {
						checks++
						if checks == when {
							if direction == SyncPush {
								writeCodexPeerProfile(t, sourceVault, map[string]string{"auth.json": codexPeerGrant("independent", "different-family", "other-workspace", base.Add(2*time.Hour))})
							} else {
								writeCodexPeerProfile(t, sourceVault, map[string]string{"config.toml": "cli_auth_credentials_store = \"keyring\"\n"})
							}
						}
					}
					return nil
				}
				var send, read peerObserver
				if direction == SyncPush {
					read = change
				} else {
					send = change
				}
				_, err := runCodexPeerSync(t, local, remote, send, read)
				if err == nil || checks < when {
					t.Fatalf("changed captured Codex source did not interrupt publication: %v", err)
				}
				if previous.Check() != nil {
					t.Fatal("failed publication did not restore the complete previous Codex profile")
				}
			})
		}
	}
}

func writeCursorPeerProfile(t *testing.T, vault string, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(vault, "cursor", "work")
	for name, data := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestGuardedCursorSyncCopiesFirstSelectedLogin(t *testing.T) {
	for _, credential := range []string{`{"apiKey":"selected-key","accessToken":"expired-cache","expiresAt":1}`, `{"accessToken":"selected-session","refreshToken":"session-alias"}`} {
		for _, direction := range []SyncDirection{SyncPush, SyncPull} {
			t.Run(fmt.Sprintf("%s/key=%t", direction, strings.Contains(credential, "apiKey")), func(t *testing.T) {
				local, remote := t.TempDir(), t.TempDir()
				sourceVault, destinationVault := local, remote
				if direction == SyncPull {
					sourceVault, destinationVault = remote, local
				}
				source := capturePeerProfile(t, writeCursorPeerProfile(t, sourceVault, map[string]string{
					"auth.json": credential, "meta.json": `{"description":"selected Cursor account"}`,
					"nested/state.json": `{"retained":"complete"}`,
				}))
				result, err := runGuardedProviderSync(t, "cursor", local, remote, ModeReplicate, nil, nil)
				if err != nil || result == nil || !result.Success || result.Operation.Direction != direction {
					t.Fatalf("first selected Cursor login was not transferred: %v", err)
				}
				destination := capturePeerProfile(t, filepath.Join(destinationVault, "cursor", "work"))
				if source.Check() != nil || destination.Digest() != source.Digest() {
					t.Fatal("transfer changed the source or omitted part of its complete snapshot")
				}
				if err := authfile.NewVault(destinationVault).ValidateProfileForSelection(authfile.CursorAuthFiles(), "work"); err != nil {
					t.Fatalf("received Cursor snapshot cannot be selected: %v", err)
				}
			})
		}
	}
}

func TestGuardedCursorSyncPreservesMatchingAndIndependentCredentials(t *testing.T) {
	for _, tc := range []struct {
		name, local, remote string
		conflict            bool
	}{
		{"same key with newer cached session", `{"apiKey":"same-key","accessToken":"new-cache","expiresAt":9999999999}`, `{"apiKey":"same-key","accessToken":"old-cache","expiresAt":1}`, false},
		{"same complete session with newer metadata", `{"accessToken":"same-session","refreshToken":"same-alias","expiresAt":9999999999}`, `{"accessToken":"same-session","refreshToken":"same-alias","expiresAt":1}`, false},
		{"different selected keys with same cache", `{"apiKey":"first-key","accessToken":"same-cache"}`, `{"apiKey":"second-key","accessToken":"same-cache"}`, true},
		{"different selected sessions with same alias", `{"accessToken":"first-session","refreshToken":"same-alias"}`, `{"accessToken":"second-session","refreshToken":"same-alias"}`, true},
		{"different aliases with same session", `{"accessToken":"same-session","refreshToken":"first-alias"}`, `{"accessToken":"same-session","refreshToken":"second-alias"}`, true},
		{"method change", `{"apiKey":"same-material"}`, `{"accessToken":"same-material"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, remote := t.TempDir(), t.TempDir()
			left := capturePeerProfile(t, writeCursorPeerProfile(t, local, map[string]string{"auth.json": tc.local, "meta.json": `{"email":"same@example.invalid","description":"local preferences"}`}))
			right := capturePeerProfile(t, writeCursorPeerProfile(t, remote, map[string]string{"auth.json": tc.remote, "meta.json": `{"email":"same@example.invalid","description":"remote preferences"}`}))
			result, err := runGuardedProviderSync(t, "cursor", local, remote, ModeReplicate, nil, nil)
			if tc.conflict {
				if err == nil {
					t.Fatal("independent selected credentials were treated as one account")
				}
			} else if err != nil || result == nil || !result.Success || result.Operation.Direction != SyncSkip {
				t.Fatalf("matching selected credentials were not an acknowledged no-op: %v", err)
			}
			if left.Check() != nil || right.Check() != nil {
				t.Fatal("sync overwrote an existing profile based on cached or unverified freshness")
			}
		})
	}
}

func TestGuardedCursorSyncRejectsUncapturedSelection(t *testing.T) {
	for _, files := range []map[string]string{
		{"cli-config.json": `{"authInfo":{"email":"keychain@example.invalid"}}`},
		{"auth.json": `{"apiKey":"first-key","apiKey":"second-key"}`},
		{"auth.json": `{"accessToken":"session","api_key":"outside-native-selection"}`},
	} {
		for _, direction := range []SyncDirection{SyncPush, SyncPull} {
			local, remote := t.TempDir(), t.TempDir()
			sourceVault, destinationVault := local, remote
			if direction == SyncPull {
				sourceVault, destinationVault = remote, local
			}
			source := capturePeerProfile(t, writeCursorPeerProfile(t, sourceVault, files))
			destination := capturePeerProfile(t, filepath.Join(destinationVault, "cursor", "work"))
			if _, err := runGuardedProviderSync(t, "cursor", local, remote, ModeReplicate, nil, nil); err == nil || source.Check() != nil || destination.Check() != nil {
				t.Fatalf("%s admitted an uncaptured or ambiguous Cursor selection: %v", direction, err)
			}
		}
	}
}

func TestGuardedCursorSyncSourceChangesRestoreLogicalSeed(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		for _, when := range []int{1, 3} {
			t.Run(fmt.Sprintf("%s/check-%d", direction, when), func(t *testing.T) {
				local, remote := t.TempDir(), t.TempDir()
				sourceVault, destinationVault := local, remote
				if direction == SyncPull {
					sourceVault, destinationVault = remote, local
				}
				writeGuardedLoginFixture(t, sourceVault, "cursor", "source-session")
				previous := capturePeerProfile(t, writeLogicalPeerSeed(t, destinationVault, "cursor"))
				checks := 0
				change := func(message *peerMessage) error {
					if message.Kind == "check_source" {
						checks++
						if checks == when {
							writeGuardedLoginFixture(t, sourceVault, "cursor", "independent-session")
						}
					}
					return nil
				}
				var send, read peerObserver
				if direction == SyncPush {
					read = change
				} else {
					send = change
				}
				_, err := runGuardedProviderSync(t, "cursor", local, remote, ModeReplicate, send, read)
				if err == nil || checks < when || previous.Check() != nil {
					t.Fatalf("changed source did not preserve the complete logical predecessor: %v", err)
				}
			})
		}
	}
}

func TestGuardedSyncExplicitHiddenProfilePreservesName(t *testing.T) {
	local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
	newer := peerGrant("new", time.Now().Add(2*time.Hour))
	source := writePeerProfile(t, local, ".personal", newer, "team", "meta.json")
	destination := writePeerProfile(t, remote, ".personal", peerGrant("old", time.Now().Add(time.Hour)), "team", "meta.json")
	before := capturePeerProfile(t, source)
	syncer := &Syncer{
		vaultPath: local, remoteVaultPath: remote,
		policy:   NewPolicyResolver(map[string]string{"claude": string(ModeReplicate)}, nil),
		peerDial: peerProcessDial(t, nil, nil),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result, err := syncer.syncProfileOperation(ctx, nil, NewMachine("peer", "localhost"), ProfileRef{Provider: "claude", Profile: ".personal"})
	if err != nil || result == nil || !result.Success || result.Error != nil {
		t.Fatalf("explicit hidden profile did not synchronize: result=%+v error=%v", result, err)
	}
	data, err := os.ReadFile(filepath.Join(destination, ".credentials.json"))
	if err != nil || !bytes.Equal(data, newer) {
		t.Fatalf("hidden destination did not receive the selected grant: %v", err)
	}
	if err := before.Check(); err != nil {
		t.Fatalf("sync changed the source hidden profile: %v", err)
	}
}

func TestGuardedSyncRejectsSharedEmailOrganizationsBeforeFreshness(t *testing.T) {
	base := time.Now().Add(time.Hour)
	for _, timing := range []string{"push", "pull", "equal", "unknown"} {
		t.Run(timing, func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			localExpiry, remoteExpiry := base, base
			switch timing {
			case "push":
				localExpiry = base.Add(time.Hour)
			case "pull":
				remoteExpiry = base.Add(time.Hour)
			case "unknown":
				localExpiry = time.Time{}
			}
			grant := peerGrant("personal", localExpiry)
			personal := writePeerProfile(t, local, "work", grant, "personal", "meta.json")
			team := writePeerProfile(t, remote, "work", peerGrant("team", remoteExpiry), "team", "meta.json")
			beforeLocal, beforeRemote := capturePeerProfile(t, personal), capturePeerProfile(t, team)
			if timing == "unknown" {
				if err := authfile.ValidateCredentialData("claude", ".credentials.json", grant); err != nil {
					t.Fatalf("unknown expiry fixture invalid: %v", err)
				}
				fresh, err := capturedClaudeFreshness(beforeLocal, "work")
				if err != nil || fresh == nil || !fresh.ExpiresAt.IsZero() {
					t.Fatalf("fixture expiry is not unknown: %v", err)
				}
			}
			_, err := runPeerSync(t, local, remote, ModeReplicate, nil, nil)
			if err == nil || !strings.Contains(err.Error(), "ownership") {
				t.Fatalf("expected ownership error: %v", err)
			}
			if beforeLocal.Check() != nil || beforeRemote.Check() != nil {
				t.Fatal("conflicting organizations changed a profile")
			}
		})
	}
}
func TestGuardedSyncPreservesExpiredVerifiedOwnerAndRestartsOffline(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		t.Run(string(direction), func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			sourceVault, destVault := local, remote
			if direction == SyncPull {
				sourceVault, destVault = remote, local
			}
			newer := peerGrant("new", time.Now().Add(-2*time.Hour))
			source := writePeerProfile(t, sourceVault, "work", newer, "team", identity.ClaudeIdentityCacheFile)
			dest := writePeerProfile(t, destVault, "work", peerGrant("old", time.Now().Add(-3*time.Hour)), "team", "meta.json")
			beforeSource, beforeDest := capturePeerProfile(t, source), capturePeerProfile(t, dest)
			result, err := runPeerSync(t, local, remote, ModeReplicate, nil, nil)
			if err != nil || result == nil || !result.Success || result.Operation.Direction != direction {
				t.Fatalf("offline transfer failed: %v", err)
			}
			if beforeSource.Check() != nil {
				t.Fatal("source changed")
			}
			if result.RecoveryPath == "" || beforeDest.CheckAt(result.RecoveryPath) != nil {
				t.Fatal("complete previous generation not reported/preserved")
			}
			restarted, err := vaulttransfer.InspectClaude(capturePeerProfile(t, dest))
			if err != nil || restarted.Binding == nil || restarted.Binding.Identity.OrganizationID != "team" {
				t.Fatalf("restart lost verified owner: %v", err)
			}
			data, err := os.ReadFile(filepath.Join(dest, ".credentials.json"))
			if err != nil || !bytes.Equal(data, newer) {
				t.Fatal("wrong credential generation installed")
			}
			if _, err := os.Stat(filepath.Join(dest, identity.ClaudeIdentityCacheFile)); !os.IsNotExist(err) {
				t.Fatal("redundant native proof was retained")
			}
			var settings map[string]any
			data, _ = os.ReadFile(filepath.Join(dest, ".claude.json"))
			_ = json.Unmarshal(data, &settings)
			if settings["theme"] != "dark" || settings["projects"] == nil {
				t.Fatal("unrelated state was lost")
			}
			account, _ := settings["oauthAccount"].(map[string]any)
			if account["organizationUuid"] != "team" {
				t.Fatal("stale account label was copied")
			}
		})
	}
}
func TestGuardedSyncRejectsUnprovenOrMismatchedCredentials(t *testing.T) {
	for _, kind := range []string{"unknown-pairs", "mismatched-access", "malformed-proof", "discard-proof"} {
		t.Run(kind, func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			old := peerGrant("old", time.Now().Add(time.Hour))
			newer := peerGrant("new", time.Now().Add(2*time.Hour))
			lp, rp := "meta.json", "meta.json"
			switch kind {
			case "unknown-pairs":
				lp = ""
				rp = ""
			case "discard-proof":
				lp = ""
			}
			if kind == "discard-proof" {
				var doc map[string]any
				_ = json.Unmarshal(old, &doc)
				doc["claudeAiOauth"].(map[string]any)["expiresAt"] = time.Now().Add(2 * time.Hour).UnixMilli()
				newer, _ = json.Marshal(doc)
			}
			ld := writePeerProfile(t, local, "work", newer, "team", lp)
			rd := writePeerProfile(t, remote, "work", old, "team", rp)
			if kind == "mismatched-access" {
				data := bytes.Replace(newer, []byte("synthetic-new-access"), []byte("synthetic-other-access"), 1)
				if err := os.WriteFile(filepath.Join(ld, ".credentials.json"), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "malformed-proof" {
				if err := os.WriteFile(filepath.Join(ld, "meta.json"), []byte(`{"claude_identity":{"token":"synthetic-secret"}}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			beforeL, beforeR := capturePeerProfile(t, ld), capturePeerProfile(t, rd)
			_, err := runPeerSync(t, local, remote, ModeReplicate, nil, nil)
			if err == nil || strings.Contains(err.Error(), "synthetic-") {
				t.Fatalf("unsafe profile not rejected confidentially: %v", err)
			}
			if beforeL.Check() != nil || beforeR.Check() != nil {
				t.Fatal("rejected profile transfer changed destination")
			}
		})
	}
}
func TestGuardedSyncExactUnverifiedPairRemainsOffline(t *testing.T) {
	local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
	old := peerGrant("same", time.Now().Add(time.Hour))
	newer := peerGrant("same", time.Now().Add(2*time.Hour))
	writePeerProfile(t, local, "work", newer, "ignored", "")
	dest := writePeerProfile(t, remote, "work", old, "ignored", "")
	result, err := runPeerSync(t, local, remote, ModeReplicate, nil, nil)
	if err != nil || !result.Success {
		t.Fatalf("exact pair rejected: %v", err)
	}
	data, _ := os.ReadFile(filepath.Join(dest, ".claude.json"))
	var settings map[string]any
	_ = json.Unmarshal(data, &settings)
	if _, present := settings["oauthAccount"]; present {
		t.Fatal("unverified owner labels survived normalization")
	}
}

func TestGuardedSyncSourceChangesRollBackPublication(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		for _, when := range []int{1, 3} {
			t.Run(fmt.Sprintf("%s/check-%d", direction, when), func(t *testing.T) {
				local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
				srcVault, dstVault := local, remote
				if direction == SyncPull {
					srcVault, dstVault = remote, local
				}
				writePeerProfile(t, srcVault, "work", peerGrant("new", time.Now().Add(2*time.Hour)), "team", "meta.json")
				dest := writePeerProfile(t, dstVault, "work", peerGrant("old", time.Now().Add(time.Hour)), "team", "meta.json")
				before := capturePeerProfile(t, dest)
				checks := 0
				change := func(message *peerMessage) error {
					if message.Kind == "check_source" {
						checks++
						if checks == when {
							writePeerProfile(t, srcVault, "work", peerGrant("independent", time.Now().Add(3*time.Hour)), "team", "meta.json")
						}
					}
					return nil
				}
				var send, read peerObserver
				if direction == SyncPush {
					read = change
				} else {
					send = change
				}
				_, err := runPeerSync(t, local, remote, ModeReplicate, send, read)
				if err == nil || checks < when {
					t.Fatalf("source change did not interrupt publication: %v", err)
				}
				if before.Check() != nil {
					t.Fatal("source race did not restore complete destination")
				}
			})
		}
	}
}
func TestGuardedSyncReportsRecoveryWhenIndependentLoginPreventsRollback(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		t.Run(string(direction), func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			srcVault, dstVault := local, remote
			if direction == SyncPull {
				srcVault, dstVault = remote, local
			}
			writePeerProfile(t, srcVault, "work", peerGrant("new", time.Now().Add(2*time.Hour)), "team", "meta.json")
			dest := writePeerProfile(t, dstVault, "work", peerGrant("old", time.Now().Add(time.Hour)), "team", "meta.json")
			before := capturePeerProfile(t, dest)
			checks := 0
			independent := peerGrant("independent", time.Now().Add(3*time.Hour))
			change := func(message *peerMessage) error {
				if message.Kind == "check_source" {
					checks++
					if checks == 3 {
						writePeerProfile(t, srcVault, "work", independent, "team", "meta.json")
						writePeerProfile(t, dstVault, "work", independent, "personal", "meta.json")
					}
				}
				return nil
			}
			var send, read peerObserver
			if direction == SyncPush {
				read = change
			} else {
				send = change
			}
			result, err := runPeerSync(t, local, remote, ModeReplicate, send, read)
			if err == nil || result == nil || result.RecoveryPath == "" {
				t.Fatal("failed publication did not report recovery")
			}
			if before.CheckAt(result.RecoveryPath) != nil {
				t.Fatal("previous login lost")
			}
			data, _ := os.ReadFile(filepath.Join(dest, ".credentials.json"))
			if !bytes.Equal(data, independent) {
				t.Fatal("rollback overwrote independent login")
			}
		})
	}
}

func runGuardedProviderSync(t *testing.T, provider, local, remote string, mode SyncMode, beforeSend, afterRead peerObserver) (*SyncResult, error) {
	t.Helper()
	syncer := &Syncer{vaultPath: local, remoteVaultPath: remote,
		policy: NewPolicyResolver(map[string]string{provider: string(mode)}, nil), peerDial: peerProcessDial(t, beforeSend, afterRead)}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result, err := syncer.syncProfileOperation(ctx, nil, NewMachine("peer", "localhost"), ProfileRef{Provider: provider, Profile: "work"})
	if err == nil && result != nil {
		err = result.Error
	}
	return result, err
}

func writeGuardedLoginFixture(t *testing.T, vault, provider, generation string) string {
	t.Helper()
	files := map[string]string{
		"meta.json":                `{"tool":"` + provider + `","profile":"work","type":"user","description":"operator label","tags":["work"]}`,
		"nested/source-state.json": `{"generation":"` + generation + `"}`,
	}
	switch provider {
	case "claude":
		files[".credentials.json"] = string(peerGrant(generation, time.Now().Add(time.Hour)))
	case "codex":
		files["auth.json"] = codexPeerGrant(generation, "family", "workspace", time.Now().Add(time.Hour))
	case "gemini":
		files["oauth_creds.json"] = geminiPeerGrant(generation, "family", time.Now().Add(time.Hour))
	case "cursor":
		files["auth.json"] = `{"accessToken":"` + generation + `","refreshToken":"` + generation + `-alias"}`
	case "grok":
		files["auth.json"] = `{"https://auth.x.ai::work":{"auth_mode":"sso","key":"` + generation + `","refresh_token":"family"}}`
		files["config.toml"] = "machine-specific = 'local-private'"
	case "agy":
		files["antigravity-oauth-token"] = `{"auth_method":"oauth-personal","token":{"access_token":"` + generation + `","refresh_token":"family"}}`
		files["oauth_creds.json"] = `{"access_token":"local-private-gemini"}`
		files["google_accounts.json"] = `{"active":"local-private@example.test"}`
	default:
		t.Fatal("unsupported guarded provider fixture")
	}
	dir := filepath.Join(vault, provider, "work")
	for name, data := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func writeLogicalPeerSeed(t *testing.T, vault, provider string) string {
	t.Helper()
	data, err := sanitizePeerMetadata([]byte(`{"description":"operator label","tags":["work"]}`), ProfileRef{Provider: provider, Profile: "work"})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(vault, provider, "work")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestGuardedNativeGrantTransfer(t *testing.T) {
	for provider, name := range map[string]string{"grok": "auth.json", "agy": "antigravity-oauth-token"} {
		for _, direction := range []SyncDirection{SyncPush, SyncPull} {
			t.Run(provider+"/"+string(direction), func(t *testing.T) {
				local, remote := t.TempDir(), t.TempDir()
				sourceVault, targetVault := local, remote
				if direction == SyncPull {
					sourceVault, targetVault = remote, local
				}
				source := capturePeerProfile(t, writeGuardedLoginFixture(t, sourceVault, provider, "private-first-login"))
				observe := func(message *peerMessage) error {
					if bytes.Contains(message.Data, []byte("local-private")) {
						t.Fatal("machine settings or shared Gemini material crossed the peer connection")
					}
					return nil
				}
				result, err := runGuardedProviderSync(t, provider, local, remote, ModeReplicate, observe, observe)
				if err != nil || result == nil || !result.Success || result.Operation.Direction != direction {
					t.Fatalf("first native login was not transferred: %v", err)
				}
				target := capturePeerProfile(t, filepath.Join(targetVault, provider, "work"))
				if len(target.Files()) != 2 || source.Check() != nil {
					t.Fatal("transfer changed the original or included unrelated artifacts")
				}
				for _, file := range []string{name, "meta.json"} {
					want, present, err := source.ReadFile(file)
					got, exists, readErr := target.ReadFile(file)
					if err != nil || !present || readErr != nil || !exists || !bytes.Equal(got, want) {
						t.Fatalf("transfer did not preserve %s", file)
					}
				}
				files, ok := authfile.GetAuthFileSet(provider)
				if !ok || authfile.NewVault(targetVault).ValidateProfileForSelection(files, "work") != nil {
					t.Fatal("received login was not selectable")
				}
				result, err = runGuardedProviderSync(t, provider, local, remote, ModeReplicate, observe, observe)
				if err != nil || result == nil || !result.Success || result.Operation.Direction != SyncSkip || source.Check() != nil || target.Check() != nil {
					t.Fatalf("matching login did not converge without replacement: %v", err)
				}
				changed := capturePeerProfile(t, writeGuardedLoginFixture(t, sourceVault, provider, "private-independent-login"))
				_, err = runGuardedProviderSync(t, provider, local, remote, ModeReplicate, observe, observe)
				if err == nil || strings.Contains(err.Error(), "private-") || changed.Check() != nil || target.Check() != nil {
					t.Fatalf("a different login with the same refresh token was not preserved: %v", err)
				}
			})
		}
	}
}

func TestNativeGrantPeerRejectsUntrustedPush(t *testing.T) {
	for _, tc := range []struct{ provider, scenario, invalid string }{
		{"grok", "two grants", `{"one":{"key":"first"},"two":{"key":"second"}}`},
		{"grok", "deployment key", `{"key":"one","deployment_key":"two"}`},
		{"grok", "duplicate", `{"key":"one","key":"two"}`},
		{"agy", "duplicate", `{"token":{"access_token":"one","access_token":"two"}}`},
		{"agy", "unsupported", `{"auth_method":"api-key","token":"ignored"}`},
		{"agy", "alias mismatch", `{"token":{"access_token":"one","accessToken":"two"}}`},
		{"grok", "conflict", ""}, {"agy", "conflict", ""},
		{"grok", "identical", ""}, {"agy", "identical", ""},
		{"grok", "extra file", ""}, {"agy", "extra file", ""},
	} {
		t.Run(tc.provider+"/"+tc.scenario, func(t *testing.T) {
			local, remote := t.TempDir(), t.TempDir()
			ref := ProfileRef{Provider: tc.provider, Profile: "work"}
			path := writeGuardedLoginFixture(t, local, tc.provider, "first")
			var destination string
			code := "ownership_conflict"
			switch tc.scenario {
			case "identical":
				code = "freshness_conflict"
				destination = writeGuardedLoginFixture(t, remote, tc.provider, "first")
			case "conflict":
				destination = writeGuardedLoginFixture(t, remote, tc.provider, "second")
			case "extra file":
				code = "invalid_snapshot"
				destination = writeLogicalPeerSeed(t, remote, tc.provider)
			default:
				destination = writeLogicalPeerSeed(t, remote, tc.provider)
				if err := os.WriteFile(filepath.Join(path, nativeGrantFile(tc.provider)), []byte(tc.invalid), 0600); err != nil {
					t.Fatal(err)
				}
			}
			captured, previous := capturePeerProfile(t, path), capturePeerProfile(t, destination)
			if tc.invalid != "" {
				if _, err := snapshotForPeer(captured, ref, false); err == nil {
					t.Fatal("sender accepted an invalid native grant")
				}
			}
			// Bypass sender validation. A receiver must independently verify
			// the file allowlist, selected grant and existing destination.
			stream, remoteWire := openPeerFixture(t, remote, tc.provider, false)
			wire := &peerSnapshot{Exists: true, Digest: captured.Digest(), source: captured}
			for _, file := range captured.Entries() {
				if file.Name == nativeGrantFile(tc.provider) || tc.scenario == "extra file" && (file.Name == "config.toml" || file.Name == "oauth_creds.json") {
					wire.Entries = append(wire.Entries, peerEntry{Name: file.Name, Size: file.Size, Checksum: file.Checksum})
				}
			}
			if err := stream.send(peerMessage{Kind: "push", Expected: remoteWire.Digest, Snapshot: wire}); err != nil {
				t.Fatal(err)
			}
			reply, err := stream.receive()
			if err == nil && reply.Kind == "ready" && tc.scenario != "extra file" {
				if err := sendPeerSnapshotData(stream, wire); err != nil {
					t.Fatal(err)
				}
				reply, err = stream.receive()
			}
			if err != nil || reply.Kind != "result" || reply.OK || reply.Code != code || previous.Check() != nil || captured.Check() != nil {
				t.Fatalf("peer did not preserve its original login: code=%q, error=%v", reply.Code, err)
			}
		})
	}
}

func TestGuardedSyncPromotesHostLocalSeedAfterExplicitReplication(t *testing.T) {
	for _, provider := range []string{"claude", "codex", "gemini", "cursor", "grok", "agy"} {
		for _, direction := range []SyncDirection{SyncPush, SyncPull} {
			t.Run(provider+"/"+string(direction), func(t *testing.T) {
				local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
				sourceVault, destinationVault := local, remote
				if direction == SyncPull {
					sourceVault, destinationVault = remote, local
				}
				source := capturePeerProfile(t, writeGuardedLoginFixture(t, sourceVault, provider, "first-login"))
				result, err := runGuardedProviderSync(t, provider, local, remote, ModeHostLocal, nil, nil)
				if err != nil || result == nil || !result.Success || result.Operation.Direction != direction {
					t.Fatalf("host-local first step failed: %v", err)
				}
				destination := filepath.Join(destinationVault, provider, "work")
				seed := capturePeerProfile(t, destination)
				if logical, err := isLogicalProfileSeed(seed, ProfileRef{Provider: provider, Profile: "work"}); err != nil || !logical {
					t.Fatalf("host-local output was not a strict logical seed: %v", err)
				}
				result, err = runGuardedProviderSync(t, provider, local, remote, ModeReplicate, nil, nil)
				if err != nil || result == nil || !result.Success || result.Operation.Direction != direction {
					t.Fatalf("explicit replication did not seed the first selected login: result=%+v error=%v", result, err)
				}
				if result.RecoveryPath == "" || seed.CheckAt(result.RecoveryPath) != nil || source.Check() != nil {
					t.Fatal("promotion lost the logical predecessor or changed its credential source")
				}
				credential := map[string]string{"claude": ".credentials.json", "codex": "auth.json", "gemini": "oauth_creds.json", "cursor": "auth.json", "grok": "auth.json", "agy": "antigravity-oauth-token"}[provider]
				other := "nested/source-state.json"
				if provider == "grok" || provider == "agy" {
					other = "meta.json"
				}
				for _, name := range []string{credential, other} {
					want, _, err := source.ReadFile(name)
					got, readErr := os.ReadFile(filepath.Join(destination, name))
					if err != nil || readErr != nil || !bytes.Equal(want, got) {
						t.Fatalf("promotion omitted selected snapshot file %s", name)
					}
				}
			})
		}
	}
}

func TestLogicalProfileSeedRecognitionRejectsPartialAndAmbiguousProfiles(t *testing.T) {
	valid := `{"tool":"codex","profile":"work","type":"user","description":"label","tags":["work"]}`
	for _, tc := range []struct {
		name, metadata, extraFile string
		directory, want           bool
	}{
		{name: "writer-shaped metadata", metadata: valid, want: true},
		{name: "required fields only", metadata: `{"tool":"codex","profile":"work","type":"user"}`, want: true},
		{name: "wrong provider", metadata: `{"tool":"claude","profile":"work","type":"user"}`},
		{name: "wrong profile", metadata: `{"tool":"codex","profile":"other","type":"user"}`},
		{name: "wrong type", metadata: `{"tool":"codex","profile":"work","type":"system"}`},
		{name: "missing type", metadata: `{"tool":"codex","profile":"work"}`},
		{name: "unknown metadata", metadata: `{"tool":"codex","profile":"work","type":"user","identity":"old-account"}`},
		{name: "ownership record", metadata: `{"tool":"codex","profile":"work","type":"user","claude_identity":{}}`},
		{name: "duplicate selector", metadata: `{"tool":"codex","tool":"codex","profile":"work","type":"user"}`},
		{name: "null tag", metadata: `{"tool":"codex","profile":"work","type":"user","tags":[null]}`},
		{name: "null description", metadata: `{"tool":"codex","profile":"work","type":"user","description":null}`},
		{name: "trailing metadata", metadata: valid + `{}`},
		{name: "malformed metadata", metadata: `{"tool":"codex"`},
		{name: "empty metadata", metadata: ""},
		{name: "empty credential artifact", metadata: valid, extraFile: "auth.json"},
		{name: "policy artifact", metadata: valid, extraFile: "config.toml"},
		{name: "unknown artifact", metadata: valid, extraFile: "notes.txt"},
		{name: "case alias", metadata: valid, extraFile: "META.JSON"},
		{name: "extra empty directory", metadata: valid, extraFile: "private", directory: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "meta.json"), []byte(tc.metadata), 0600); err != nil {
				t.Fatal(err)
			}
			if tc.extraFile != "" {
				path := filepath.Join(dir, tc.extraFile)
				var err error
				if tc.directory {
					err = os.Mkdir(path, 0700)
				} else {
					err = os.WriteFile(path, nil, 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			before := capturePeerProfile(t, dir)
			got, err := isLogicalProfileSeed(before, ProfileRef{Provider: "codex", Profile: "work"})
			if err != nil || got != tc.want || before.Check() != nil {
				t.Fatalf("logical seed recognition = %v, error=%v, want %v", got, err, tc.want)
			}
		})
	}
}

func TestGuardedSyncPreservesLogicalProfilesWithoutCredentialSource(t *testing.T) {
	for _, provider := range []string{"claude", "codex", "gemini", "cursor", "grok", "agy"} {
		for _, remoteExists := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/remote-seed=%t", provider, remoteExists), func(t *testing.T) {
				local, remote := t.TempDir(), t.TempDir()
				left := capturePeerProfile(t, writeLogicalPeerSeed(t, local, provider))
				rightPath := filepath.Join(remote, provider, "work")
				if remoteExists {
					writeLogicalPeerSeed(t, remote, provider)
				}
				right := capturePeerProfile(t, rightPath)
				result, err := runGuardedProviderSync(t, provider, local, remote, ModeReplicate, nil, nil)
				if err != nil || result == nil || !result.Success || result.Operation.Direction != SyncSkip {
					t.Fatalf("credentialless profiles were not preserved as a skip: result=%+v error=%v", result, err)
				}
				if left.Check() != nil || right.Check() != nil {
					t.Fatal("replication fabricated a credential source from logical metadata")
				}
			})
		}
	}
}

func TestGuardedSyncSeedPromotionPreservesIndependentDestinationLogin(t *testing.T) {
	for _, provider := range []string{"codex", "cursor", "grok", "agy"} {
		for _, direction := range []SyncDirection{SyncPush, SyncPull} {
			t.Run(provider+"/"+string(direction), func(t *testing.T) {
				local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
				sourceVault, destinationVault := local, remote
				if direction == SyncPull {
					sourceVault, destinationVault = remote, local
				}
				writeGuardedLoginFixture(t, sourceVault, provider, "source")
				writeLogicalPeerSeed(t, destinationVault, provider)
				var independent *vaulttransfer.Snapshot
				change := func(message *peerMessage) error {
					if message.Kind == string(direction) && independent == nil {
						independent = capturePeerProfile(t, writeGuardedLoginFixture(t, destinationVault, provider, "independent-login"))
					}
					return nil
				}
				_, err := runGuardedProviderSync(t, provider, local, remote, ModeReplicate, change, nil)
				if err == nil || independent == nil || independent.Check() != nil {
					t.Fatalf("logical promotion overwrote an independently installed login: %v", err)
				}
			})
		}
	}
}

func TestGuardedSyncRefusesPartialLogicalDestination(t *testing.T) {
	for _, provider := range []string{"claude", "codex", "gemini", "cursor", "grok", "agy"} {
		for _, kind := range []string{"empty credential", "unknown artifact", "unknown identity"} {
			t.Run(provider+"/"+kind, func(t *testing.T) {
				local, remote := t.TempDir(), t.TempDir()
				source := capturePeerProfile(t, writeGuardedLoginFixture(t, local, provider, "source"))
				destination := writeLogicalPeerSeed(t, remote, provider)
				name, data := "notes.txt", []byte("private saved state")
				if kind == "empty credential" {
					name, data = "auth.json", []byte(`{}`)
					if provider == "gemini" {
						name = "oauth_creds.json"
					} else if provider == "agy" {
						name = "antigravity-oauth-token"
					}
				}
				if kind == "unknown identity" {
					name = "meta.json"
					data = []byte(`{"tool":"` + provider + `","profile":"work","type":"user","identity":"prior-account"}`)
				}
				if err := os.WriteFile(filepath.Join(destination, name), data, 0600); err != nil {
					t.Fatal(err)
				}
				previous := capturePeerProfile(t, destination)
				_, err := runGuardedProviderSync(t, provider, local, remote, ModeReplicate, nil, nil)
				if err == nil || previous.Check() != nil || source.Check() != nil {
					t.Fatalf("partial profile was treated as an empty logical destination: %v", err)
				}
			})
		}
	}
}

func TestSyncPeerNeverPublishesLogicalMetadataAsCredentials(t *testing.T) {
	for _, provider := range []string{"claude", "codex", "gemini", "cursor", "grok", "agy"} {
		for _, kind := range []string{"seed into existing login", "partial source into seed"} {
			t.Run(provider+"/"+kind, func(t *testing.T) {
				local, remote := t.TempDir(), t.TempDir()
				source := writeLogicalPeerSeed(t, local, provider)
				var destination string
				if kind == "seed into existing login" {
					destination = writeGuardedLoginFixture(t, remote, provider, "existing-login")
				} else {
					destination = writeLogicalPeerSeed(t, remote, provider)
					name := "auth.json"
					if provider == "gemini" {
						name = "oauth_creds.json"
					} else if provider == "agy" {
						name = "antigravity-oauth-token"
					}
					if err := os.WriteFile(filepath.Join(source, name), []byte(`{}`), 0600); err != nil {
						t.Fatal(err)
					}
				}
				previous, incoming := capturePeerProfile(t, destination), capturePeerProfile(t, source)
				stream, remoteWire := openPeerFixture(t, remote, provider, false)
				wire := &peerSnapshot{Exists: true, Digest: incoming.Digest(), source: incoming}
				for _, entry := range incoming.Entries() {
					if entry.Name != "." {
						wire.Entries = append(wire.Entries, peerEntry{Name: filepath.ToSlash(entry.Name), Dir: entry.Dir, Size: entry.Size, Checksum: entry.Checksum})
					}
				}
				if err := stream.send(peerMessage{Kind: "push", Expected: remoteWire.Digest, Snapshot: wire}); err != nil {
					t.Fatal(err)
				}
				ready, err := stream.receive()
				if err != nil || ready.Kind != "ready" {
					t.Fatalf("peer did not accept a structurally bounded payload: %v", err)
				}
				if err := sendPeerSnapshotData(stream, wire); err != nil {
					t.Fatal(err)
				}
				result, err := stream.receive()
				if err != nil || result.OK || result.Code != "ownership_conflict" || previous.Check() != nil {
					t.Fatalf("peer accepted a credentialless source: code=%q error=%v", result.Code, err)
				}
			})
		}
	}
}

func TestGuardedSyncHostLocalSeedsOnlyLogicalMetadata(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		t.Run(string(direction), func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			srcVault, dstVault := local, remote
			if direction == SyncPull {
				srcVault, dstVault = remote, local
			}
			source := writePeerProfile(t, srcVault, "work", peerGrant("private", time.Now().Add(time.Hour)), "team", "meta.json")
			before := capturePeerProfile(t, source)
			check := func(message *peerMessage) error {
				if message.Kind == "chunk" && (message.Name != "meta.json" || bytes.Contains(message.Data, []byte("synthetic-")) || bytes.Contains(message.Data, []byte("claude_identity")) || bytes.Contains(message.Data, []byte("identity_keys"))) {
					return errors.New("host-local wire included private data")
				}
				return nil
			}
			result, err := runPeerSync(t, local, remote, ModeHostLocal, check, check)
			if err != nil || !result.Success || result.Operation.Direction != direction {
				t.Fatalf("metadata seed failed: %v", err)
			}
			dest := filepath.Join(dstVault, "claude", "work")
			entries, err := os.ReadDir(dest)
			if err != nil || len(entries) != 1 || entries[0].Name() != "meta.json" {
				t.Fatal("metadata seed copied credentials")
			}
			data, _ := os.ReadFile(filepath.Join(dest, "meta.json"))
			var meta map[string]any
			_ = json.Unmarshal(data, &meta)
			if meta["description"] != "operator label" || meta["profile"] != "work" || meta["tool"] != "claude" || meta["identity"] != nil {
				t.Fatal("logical metadata was not sanitized")
			}
			if before.Check() != nil {
				t.Fatal("metadata seed changed source")
			}
		})
	}
}
func TestGuardedSyncHostLocalSeedsWithOversizedExcludedHistory(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		t.Run(string(direction), func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			sourceVault, destinationVault := local, remote
			if direction == SyncPull {
				sourceVault, destinationVault = remote, local
			}
			source := writePeerProfile(t, sourceVault, "work", peerGrant("private", time.Now().Add(time.Hour)), "team", "meta.json")
			history, err := os.OpenFile(filepath.Join(source, "private.history"), os.O_CREATE|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			if err := history.Truncate(peerFileLimit("private.history") + 1); err != nil {
				history.Close()
				t.Fatal(err)
			}
			if err := history.Close(); err != nil {
				t.Fatal(err)
			}
			before := capturePeerProfile(t, source)
			inspect := func(message *peerMessage) error {
				if message.Snapshot != nil {
					for _, entry := range message.Snapshot.Entries {
						if entry.Name != "meta.json" {
							return errors.New("excluded private history entered manifest")
						}
					}
				}
				if message.Kind == "chunk" && (message.Name != "meta.json" || bytes.Contains(message.Data, []byte("synthetic-")) || bytes.Contains(message.Data, []byte("claude_identity"))) {
					return errors.New("excluded private payload entered wire")
				}
				return nil
			}
			result, err := runPeerSync(t, local, remote, ModeHostLocal, inspect, inspect)
			if err != nil || result == nil || !result.Success || result.Operation.Direction != direction {
				t.Fatalf("excluded history prevented metadata seed: %v", err)
			}
			entries, err := os.ReadDir(filepath.Join(destinationVault, "claude", "work"))
			if err != nil || len(entries) != 1 || entries[0].Name() != "meta.json" {
				t.Fatal("metadata seed published an excluded payload")
			}
			if err := before.Check(); err != nil {
				t.Fatalf("metadata seed changed the complete source generation: %v", err)
			}
		})
	}

}
func TestGuardedSyncHostLocalRefusesConcurrentDestinationCreation(t *testing.T) {
	local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
	writePeerProfile(t, local, "work", peerGrant("source", time.Now().Add(time.Hour)), "team", "meta.json")
	var concurrent *vaulttransfer.Snapshot
	change := func(message *peerMessage) error {
		if message.Kind == "push" {
			dest := writePeerProfile(t, remote, "work", peerGrant("login", time.Now().Add(time.Hour)), "personal", "meta.json")
			concurrent = capturePeerProfile(t, dest)
		}
		return nil
	}
	_, err := runPeerSync(t, local, remote, ModeHostLocal, change, nil)
	if err == nil || concurrent == nil || concurrent.Check() != nil {
		t.Fatal("metadata seed replaced a concurrent login")
	}
}
func TestGuardedSyncStreamsChunksAndRejectsCorruption(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(fmt.Sprint(corrupt), func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			source := writePeerProfile(t, local, "work", peerGrant("new", time.Now().Add(2*time.Hour)), "team", "meta.json")
			dest := writePeerProfile(t, remote, "work", peerGrant("old", time.Now().Add(time.Hour)), "team", "meta.json")
			policy, _ := json.Marshal(map[string]string{"policy": strings.Repeat("x", 3*peerChunkBytes+11)})
			if err := os.WriteFile(filepath.Join(source, "settings.json"), policy, 0600); err != nil {
				t.Fatal(err)
			}
			before := capturePeerProfile(t, dest)
			chunks := 0
			observe := func(message *peerMessage) error {
				if message.Kind == "chunk" && message.Name == "settings.json" {
					chunks++
					if len(message.Data) > peerChunkBytes {
						return errors.New("oversized chunk")
					}
					if corrupt && chunks == 2 {
						message.Data[0] ^= 1
					}
				}
				return nil
			}
			result, err := runPeerSync(t, local, remote, ModeReplicate, observe, nil)
			if chunks < 4 {
				t.Fatal("policy was not streamed in bounded chunks")
			}
			if corrupt {
				if err == nil || before.Check() != nil {
					t.Fatal("corrupt stream published")
				}
				return
			}
			if err != nil || !result.Success {
				t.Fatalf("chunked transfer failed: %v", err)
			}
			data, _ := os.ReadFile(filepath.Join(dest, "settings.json"))
			if !bytes.Equal(data, policy) {
				t.Fatal("streamed policy changed")
			}
		})
	}
}

func openPeerFixture(t *testing.T, remote, provider string, metadataOnly bool) (*peerStream, *peerSnapshot) {
	t.Helper()
	connection, err := peerProcessDial(t, nil, nil)(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	stream := &peerStream{connection: connection}
	ref := ProfileRef{Provider: provider, Profile: "work"}
	if err := stream.send(peerMessage{Kind: "open", Vault: remote, Provider: ref.Provider, Profile: ref.Profile, MetadataOnly: metadataOnly}); err != nil {
		t.Fatal(err)
	}
	message, err := stream.receive()
	if err != nil || message.Kind != "snapshot" {
		t.Fatalf("peer did not capture snapshot: %v", err)
	}
	_, cleanup, err := receivePeerSnapshot(stream, t.TempDir(), message.Snapshot, ref, metadataOnly)
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
	return stream, message.Snapshot
}
func TestSyncPeerIndependentlyRejectsWrongOwner(t *testing.T) {
	local, remote := t.TempDir(), t.TempDir()
	source := writePeerProfile(t, local, "work", peerGrant("personal", time.Now().Add(2*time.Hour)), "personal", "meta.json")
	dest := writePeerProfile(t, remote, "work", peerGrant("team", time.Now().Add(time.Hour)), "team", "meta.json")
	before := capturePeerProfile(t, dest)
	stream, remoteWire := openPeerFixture(t, remote, "claude", false)
	wire, err := snapshotForPeer(capturePeerProfile(t, source), ProfileRef{Provider: "claude", Profile: "work"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.send(peerMessage{Kind: "push", Expected: remoteWire.Digest, Snapshot: wire}); err != nil {
		t.Fatal(err)
	}
	ready, err := stream.receive()
	if err != nil || ready.Kind != "ready" {
		t.Fatalf("peer did not accept stream: %v", err)
	}
	if err := sendPeerSnapshotData(stream, wire); err != nil {
		t.Fatal(err)
	}
	result, err := stream.receive()
	if err != nil || result.OK || result.Code != "ownership_conflict" || before.Check() != nil {
		t.Fatalf("remote owner boundary failed: %v", err)
	}
}

func TestGeminiSyncPeerIndependentlyChecksOwnershipAndFreshness(t *testing.T) {
	for _, scenario := range []string{"different family", "older credential", "equal expiry", "unknown expiry", "direct token route"} {
		t.Run(scenario, func(t *testing.T) {
			local, remote := t.TempDir(), t.TempDir()
			base := time.Now().Add(time.Hour)
			incomingExpiry, incomingFamily := base.Add(time.Hour), "family"
			wantCode := "freshness_conflict"
			switch scenario {
			case "different family":
				incomingFamily, wantCode = "other-family", "ownership_conflict"
			case "older credential":
				incomingExpiry = base.Add(-time.Hour)
			case "equal expiry":
				incomingExpiry = base
			case "unknown expiry":
				incomingExpiry = time.Time{}
			case "direct token route":
				wantCode = "ownership_conflict"
			}
			source := writeGeminiPeerProfile(t, local, map[string]string{"oauth_creds.json": geminiPeerGrant("incoming", incomingFamily, incomingExpiry)})
			if scenario == "direct token route" {
				writeGeminiPeerProfile(t, local, map[string]string{"settings.json": `{"selectedAuthType":"oauth-personal"}`, ".env": "GOOGLE_GENAI_USE_GCA=false\nGOOGLE_CLOUD_ACCESS_TOKEN=synthetic-other-account\n"})
			}
			destination := writeGeminiPeerProfile(t, remote, map[string]string{"oauth_creds.json": geminiPeerGrant("current", "family", base)})
			previous := capturePeerProfile(t, destination)
			stream, remoteWire := openPeerFixture(t, remote, "gemini", false)
			captured := capturePeerProfile(t, source)
			var wire *peerSnapshot
			if scenario == "direct token route" {
				// A modified sender can construct a structurally valid wire
				// snapshot without running its own source selection checks.
				wire = &peerSnapshot{Exists: true, Digest: captured.Digest(), source: captured}
				for _, entry := range captured.Entries() {
					if entry.Name != "." {
						wire.Entries = append(wire.Entries, peerEntry{Name: filepath.ToSlash(entry.Name), Dir: entry.Dir, Size: entry.Size, Checksum: entry.Checksum})
					}
				}
			} else {
				var err error
				wire, err = snapshotForPeer(captured, ProfileRef{Provider: "gemini", Profile: "work"}, false)
				if err != nil {
					t.Fatal(err)
				}
			}
			// Bypass the client planner. The receiving process must reject
			// the payload before publication even for a modified sender.
			if err := stream.send(peerMessage{Kind: "push", Expected: remoteWire.Digest, Snapshot: wire}); err != nil {
				t.Fatal(err)
			}
			ready, err := stream.receive()
			if err != nil || ready.Kind != "ready" {
				t.Fatalf("peer did not accept a bounded payload: %v", err)
			}
			if err := sendPeerSnapshotData(stream, wire); err != nil {
				t.Fatal(err)
			}
			result, err := stream.receive()
			if err != nil || result.Kind != "result" || result.OK || result.Code != wantCode || previous.Check() != nil {
				t.Fatalf("peer did not independently preserve its credential: code=%q error=%v", result.Code, err)
			}
		})
	}
}

func TestCodexSyncPeerIndependentlyChecksSelectedOwnershipAndFreshness(t *testing.T) {
	for _, scenario := range []string{"different family", "different workspace", "older credential", "equal expiry", "unknown expiry", "different method", "keychain source"} {
		t.Run(scenario, func(t *testing.T) {
			local, remote := t.TempDir(), t.TempDir()
			base := time.Now().Add(time.Hour)
			expiry, family, workspace := base.Add(time.Hour), "family", "workspace"
			wantCode := "freshness_conflict"
			switch scenario {
			case "different family":
				family, wantCode = "other-family", "ownership_conflict"
			case "different workspace":
				workspace, wantCode = "other-workspace", "ownership_conflict"
			case "older credential":
				expiry = base.Add(-time.Hour)
			case "equal expiry":
				expiry = base
			case "unknown expiry":
				expiry = time.Time{}
			case "different method", "keychain source":
				wantCode = "ownership_conflict"
			}
			files := map[string]string{"auth.json": codexPeerGrant("incoming", family, workspace, expiry)}
			if scenario == "different method" {
				files["auth.json"] = `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-unrelated-key"}`
			}
			if scenario == "keychain source" {
				files["config.toml"] = "cli_auth_credentials_store = \"keyring\"\n"
			}
			captured := capturePeerProfile(t, writeCodexPeerProfile(t, local, files))
			previous := capturePeerProfile(t, writeCodexPeerProfile(t, remote, map[string]string{"auth.json": codexPeerGrant("current", "family", "workspace", base)}))
			stream, remoteWire := openPeerFixture(t, remote, "codex", false)
			// Construct a wire snapshot directly: a modified sender may bypass
			// both its planner and selected-source inspection.
			wire := &peerSnapshot{Exists: true, Digest: captured.Digest(), source: captured}
			for _, entry := range captured.Entries() {
				if entry.Name != "." {
					wire.Entries = append(wire.Entries, peerEntry{Name: filepath.ToSlash(entry.Name), Dir: entry.Dir, Size: entry.Size, Checksum: entry.Checksum})
				}
			}
			if err := stream.send(peerMessage{Kind: "push", Expected: remoteWire.Digest, Snapshot: wire}); err != nil {
				t.Fatal(err)
			}
			ready, err := stream.receive()
			if err != nil || ready.Kind != "ready" {
				t.Fatalf("peer did not accept a bounded payload: %v", err)
			}
			if err := sendPeerSnapshotData(stream, wire); err != nil {
				t.Fatal(err)
			}
			result, err := stream.receive()
			if err != nil || result.Kind != "result" || result.OK || result.Code != wantCode || previous.Check() != nil {
				t.Fatalf("peer did not independently preserve its selected login: code=%q error=%v", result.Code, err)
			}
		})
	}
}

func TestCursorSyncPeerIndependentlyPreservesSelectedCredentials(t *testing.T) {
	for _, tc := range []struct {
		name, incoming, current, code string
	}{
		{"same key newer cache", `{"apiKey":"same-key","accessToken":"new-cache","expiresAt":9999999999}`, `{"apiKey":"same-key","accessToken":"old-cache","expiresAt":1}`, "freshness_conflict"},
		{"same session newer hint", `{"accessToken":"same-session","refreshToken":"same-alias","expiresAt":9999999999}`, `{"accessToken":"same-session","refreshToken":"same-alias"}`, "freshness_conflict"},
		{"different keys common cache", `{"apiKey":"first-key","accessToken":"same-cache"}`, `{"apiKey":"second-key","accessToken":"same-cache"}`, "ownership_conflict"},
		{"different sessions common alias", `{"accessToken":"first-session","refreshToken":"same-alias"}`, `{"accessToken":"second-session","refreshToken":"same-alias"}`, "ownership_conflict"},
		{"different native keys common case decoy", `{"apiKey":"first-key","APIKEY":"same-decoy"}`, `{"apiKey":"second-key","APIKEY":"same-decoy"}`, "ownership_conflict"},
		{"different method", `{"apiKey":"same-material"}`, `{"accessToken":"same-material"}`, "ownership_conflict"},
		{"duplicate key into seed", `{"apiKey":"first-key","apiKey":"second-key"}`, "", "ownership_conflict"},
		{"malformed auth into seed", `{"apiKey":`, "", "ownership_conflict"},
		{"conflicting alias into seed", `{"apiKey":"selected-key","api_key":"different-key"}`, "", "ownership_conflict"},
		{"keychain metadata into seed", "", "", "ownership_conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, remote := t.TempDir(), t.TempDir()
			files := map[string]string{"meta.json": `{"email":"same@example.invalid","account_id":"same-unverified-account"}`}
			if tc.incoming == "" {
				files["cli-config.json"] = `{"authInfo":{"email":"same@example.invalid"}}`
			} else {
				files["auth.json"] = tc.incoming
			}
			captured := capturePeerProfile(t, writeCursorPeerProfile(t, local, files))
			var destination string
			if tc.current == "" {
				destination = writeLogicalPeerSeed(t, remote, "cursor")
			} else {
				destination = writeCursorPeerProfile(t, remote, map[string]string{"auth.json": tc.current, "meta.json": files["meta.json"]})
			}
			previous := capturePeerProfile(t, destination)
			stream, remoteWire := openPeerFixture(t, remote, "cursor", false)
			// Receiver admission must remain effective when a sender omits its
			// planner and credential validation but sends a bounded snapshot.
			wire := &peerSnapshot{Exists: true, Digest: captured.Digest(), source: captured}
			for _, entry := range captured.Entries() {
				if entry.Name != "." {
					wire.Entries = append(wire.Entries, peerEntry{Name: filepath.ToSlash(entry.Name), Dir: entry.Dir, Size: entry.Size, Checksum: entry.Checksum})
				}
			}
			if err := stream.send(peerMessage{Kind: "push", Expected: remoteWire.Digest, Snapshot: wire}); err != nil {
				t.Fatal(err)
			}
			ready, err := stream.receive()
			if err != nil || ready.Kind != "ready" {
				t.Fatalf("peer did not accept a structurally bounded snapshot: %v", err)
			}
			if err := sendPeerSnapshotData(stream, wire); err != nil {
				t.Fatal(err)
			}
			result, err := stream.receive()
			if err != nil || result.Kind != "result" || result.OK || result.Code != tc.code || previous.Check() != nil || captured.Check() != nil {
				t.Fatalf("receiver did not independently preserve account selection: code=%q error=%v", result.Code, err)
			}
		})
	}
}

func TestSyncPeerRejectsChangedDigestAndUnsafePaths(t *testing.T) {
	for _, kind := range []string{"digest", "traversal", "device", "trailing-dot", "case-alias", "directory-case"} {
		t.Run(kind, func(t *testing.T) {
			local, remote := t.TempDir(), t.TempDir()
			source := writePeerProfile(t, local, "work", peerGrant("new", time.Now().Add(2*time.Hour)), "team", "meta.json")
			dest := writePeerProfile(t, remote, "work", peerGrant("old", time.Now().Add(time.Hour)), "team", "meta.json")
			before := capturePeerProfile(t, dest)
			stream, remoteWire := openPeerFixture(t, remote, "claude", false)
			wire, err := snapshotForPeer(capturePeerProfile(t, source), ProfileRef{Provider: "claude", Profile: "work"}, false)
			if err != nil {
				t.Fatal(err)
			}
			expected := remoteWire.Digest
			switch kind {
			case "digest":
				expected = strings.Repeat("0", 64)
			case "traversal":
				wire.Entries[0].Name = "../outside"
			case "device":
				wire.Entries[0].Name = "NUL.json"
			case "trailing-dot":
				wire.Entries[0].Name = "auth.json."
			case "case-alias":
				other := wire.Entries[0]
				other.Name = strings.ToUpper(other.Name)
				wire.Entries = append(wire.Entries, other)
			case "directory-case":
				wire.Entries = append(wire.Entries, peerEntry{Name: "Parent", Dir: true}, peerEntry{Name: "parent/sub", Dir: true})
			}
			if err := stream.send(peerMessage{Kind: "push", Expected: expected, Snapshot: wire}); err != nil {
				t.Fatal(err)
			}
			result, err := stream.receive()
			if err != nil || result.Kind != "result" || result.OK || before.Check() != nil {
				t.Fatalf("unsafe request accepted: %v", err)
			}
		})
	}
}

func TestGuardedSyncUsesConfiguredRemoteDataRoot(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		t.Run(string(direction), func(t *testing.T) {
			base := t.TempDir()
			local := filepath.Join(base, "local")
			fallback := filepath.Join(base, "default-vault")
			dataRoot := filepath.Join(base, "custom caam")
			remote := filepath.Join(dataRoot, "vault")
			sourceVault, destVault := local, remote
			if direction == SyncPull {
				sourceVault, destVault = remote, local
			}
			newer := peerGrant("custom-new", time.Now().Add(2*time.Hour))
			source := writePeerProfile(t, sourceVault, "work", newer, "team", "meta.json")
			dest := writePeerProfile(t, destVault, "work", peerGrant("custom-old", time.Now().Add(time.Hour)), "team", "meta.json")
			decoy := writePeerProfile(t, fallback, "work", peerGrant("decoy", time.Now().Add(3*time.Hour)), "personal", "meta.json")
			beforeSource, beforeDecoy := capturePeerProfile(t, source), capturePeerProfile(t, decoy)
			machine := NewMachine("custom-root-peer", "localhost")
			machine.RemotePath = filepath.ToSlash(dataRoot)
			opened := false
			syncer := &Syncer{vaultPath: local, remoteVaultPath: fallback, policy: NewPolicyResolver(map[string]string{"claude": string(ModeReplicate)}, nil), peerDial: peerProcessDial(t, func(message *peerMessage) error {
				if message.Kind == "open" {
					opened = true
					if message.Vault != filepath.ToSlash(remote) {
						return errors.New("wrong remote namespace")
					}
				}
				return nil
			}, nil)}
			result, err := syncer.syncProfileOperation(context.Background(), nil, machine, ProfileRef{Provider: "claude", Profile: "work"})
			if err != nil || result == nil || result.Error != nil || !result.Success || result.Operation.Direction != direction || !opened {
				t.Fatalf("custom-root sync failed: %v", err)
			}
			data, _ := os.ReadFile(filepath.Join(dest, ".credentials.json"))
			if !bytes.Equal(data, newer) {
				t.Fatal("wrong custom-root grant")
			}
			if beforeSource.Check() != nil || beforeDecoy.Check() != nil {
				t.Fatal("custom-root sync changed unselected default vault or source")
			}
		})
	}
}
func TestGuardedSyncRejectsVaultSymlinkBeforeLockCreation(t *testing.T) {
	for _, side := range []string{"local", "peer"} {
		t.Run(side, func(t *testing.T) {
			base := t.TempDir()
			foreign := filepath.Join(base, "foreign")
			if err := os.Mkdir(foreign, 0700); err != nil {
				t.Fatal(err)
			}
			alias := filepath.Join(base, "alias")
			if err := os.Symlink(foreign, alias); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			if side == "local" {
				_, err := runPeerSync(t, alias, filepath.Join(base, "remote"), ModeReplicate, nil, nil)
				if err == nil {
					t.Fatal("symlinked local vault accepted")
				}
			} else {
				connection, err := peerProcessDial(t, nil, nil)(context.Background(), nil)
				if err != nil {
					t.Fatal(err)
				}
				stream := &peerStream{connection: connection}
				if err := stream.send(peerMessage{Kind: "open", Vault: alias, Provider: "claude", Profile: "work"}); err != nil {
					t.Fatal(err)
				}
				response, err := stream.receive()
				if err == nil && response.OK {
					t.Fatal("symlinked remote vault accepted")
				}
			}
			entries, err := os.ReadDir(foreign)
			if err != nil || len(entries) != 0 {
				t.Fatal("rejected vault alias created an external lock")
			}
		})
	}
}
func TestGuardedSyncIncomingCleanupPreservesReboundVault(t *testing.T) {
	for _, direction := range []SyncDirection{SyncPush, SyncPull} {
		t.Run(string(direction), func(t *testing.T) {
			base := t.TempDir()
			local, remote := filepath.Join(base, "local"), filepath.Join(base, "remote")
			sourceVault, receiverVault := local, remote
			if direction == SyncPull {
				sourceVault, receiverVault = remote, local
			}
			newer := peerGrant("new", time.Now().Add(2*time.Hour))
			source := capturePeerProfile(t, writePeerProfile(t, sourceVault, "work", newer, "team", "meta.json"))
			previous := capturePeerProfile(t, writePeerProfile(t, receiverVault, "work", peerGrant("old", time.Now().Add(time.Hour)), "team", "meta.json"))
			retained, foreign := filepath.Join(base, "retained"), filepath.Join(base, "foreign")
			if err := os.Mkdir(foreign, 0700); err != nil {
				t.Fatal(err)
			}
			stageName := ""
			rebind := func(message *peerMessage) error {
				if message.Kind != "check_source" || stageName != "" {
					return nil
				}
				entries, err := os.ReadDir(receiverVault)
				if err != nil {
					return err
				}
				for _, entry := range entries {
					if strings.HasPrefix(entry.Name(), "_caam-vault-backup~sync-incoming-") {
						stageName = entry.Name()
						break
					}
				}
				if stageName == "" {
					return errors.New("missing incoming stage")
				}
				if err := os.Rename(receiverVault, retained); err != nil {
					return err
				}
				if err := os.Symlink(foreign, receiverVault); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
				if err := os.Mkdir(filepath.Join(foreign, stageName), 0700); err != nil {
					return err
				}
				return os.WriteFile(filepath.Join(foreign, stageName, "private.json"), []byte("independent"), 0600)
			}
			var send, read peerObserver
			if direction == SyncPush {
				read = rebind
			} else {
				send = rebind
			}
			_, err := runPeerSync(t, local, remote, ModeReplicate, send, read)
			if err == nil || stageName == "" {
				t.Fatal("vault rebind did not interrupt publication")
			}
			data, err := os.ReadFile(filepath.Join(foreign, stageName, "private.json"))
			if err != nil || string(data) != "independent" {
				t.Fatal("cleanup touched foreign stage")
			}
			data, err = os.ReadFile(filepath.Join(retained, stageName, ".credentials.json"))
			if err != nil || !bytes.Equal(data, newer) {
				t.Fatal("uncertain incoming stage was deleted")
			}
			if source.Check() != nil || capturePeerProfile(t, filepath.Join(retained, "claude", "work")).Digest() != previous.Digest() {
				t.Fatal("vault rebind changed profile data")
			}
			if _, err := os.Stat(filepath.Join(foreign, "claude", "work")); !os.IsNotExist(err) {
				t.Fatal("publication escaped to rebound vault")
			}
		})
	}
}
func TestPeerIncomingStageCleanupPreservesReusedName(t *testing.T) {
	vault := t.TempDir()
	stage, cleanup, err := newPeerIncomingStage(vault)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err := os.WriteFile(filepath.Join(stage, "auth.json"), []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	retained := filepath.Join(vault, "retained-stage")
	if err := os.Rename(stage, retained); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "auth.json"), []byte("independent"), 0600); err != nil {
		t.Fatal(err)
	}
	cleanup()
	for path, want := range map[string]string{retained: "original", stage: "independent"} {
		data, err := os.ReadFile(filepath.Join(path, "auth.json"))
		if err != nil || string(data) != want {
			t.Fatal("cleanup removed an unowned stage")
		}
	}
}

type inertPeer struct{ reader *bytes.Reader }

func (p *inertPeer) Read(data []byte) (int, error) { return p.reader.Read(data) }
func (*inertPeer) Write(data []byte) (int, error)  { return len(data), nil }
func (*inertPeer) Close() error                    { return nil }
func TestGuardedSyncUnsupportedPeerNeverFallsBackOrExposesOutput(t *testing.T) {
	for _, provider := range []string{"claude", "gemini", "cursor", "grok", "agy"} {
		t.Run(provider, func(t *testing.T) {
			local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
			var source string
			if provider == "cursor" || provider == "grok" || provider == "agy" {
				source = writeGuardedLoginFixture(t, local, provider, "selected-session")
			} else if provider == "gemini" {
				source = writeGeminiPeerProfile(t, local, map[string]string{"oauth_creds.json": geminiPeerGrant("new", "family", time.Now().Add(time.Hour))})
			} else {
				source = writePeerProfile(t, local, "work", peerGrant("new", time.Now().Add(time.Hour)), "team", "meta.json")
			}
			before := capturePeerProfile(t, source)
			syncer := &Syncer{vaultPath: local, remoteVaultPath: remote, policy: NewPolicyResolver(map[string]string{provider: "replicate"}, nil), peerDial: func(context.Context, *SSHClient) (io.ReadWriteCloser, error) {
				return &inertPeer{reader: bytes.NewReader([]byte("unknown command synthetic-private-access"))}, nil
			}}
			_, err := syncer.syncProfileOperation(context.Background(), nil, nil, ProfileRef{Provider: provider, Profile: "work"})
			if !errors.Is(err, errPeerUnavailable) || strings.Contains(err.Error(), "synthetic-") || before.Check() != nil {
				t.Fatalf("unsupported peer did not fail confidentially: %v", err)
			}
			if _, err := os.Stat(remote); !os.IsNotExist(err) {
				t.Fatal("unsupported peer caused fallback writes")
			}
		})
	}
}

func TestGuardedGeminiSyncRequiresPeerSupportWithoutLegacyFallback(t *testing.T) {
	local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
	source := capturePeerProfile(t, writeGeminiPeerProfile(t, local, map[string]string{"oauth_creds.json": geminiPeerGrant("new", "family", time.Now().Add(time.Hour))}))
	requests := make(chan peerMessage, 1)
	syncer := &Syncer{vaultPath: local, remoteVaultPath: remote, policy: NewPolicyResolver(nil, nil), peerDial: func(context.Context, *SSHClient) (io.ReadWriteCloser, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			request, _ := (&peerStream{connection: server}).receive()
			requests <- request
			// Protocol-1 peers predating Gemini support close the request
			// when its provider is neither Claude nor metadata-only.
		}()
		return client, nil
	}}
	_, err := syncer.syncProfileOperation(context.Background(), nil, NewMachine("old-peer", "localhost"), ProfileRef{Provider: "gemini", Profile: "work"})
	if !errors.Is(err, errPeerUnavailable) || source.Check() != nil {
		t.Fatalf("older peer did not produce an update-required error while preserving the source: %v", err)
	}
	request := <-requests
	if request.Version != 1 || request.Kind != "open" || request.Provider != "gemini" || request.MetadataOnly {
		t.Fatal("sync did not negotiate the full Gemini profile with the existing protocol")
	}
	if _, err := os.Stat(remote); !os.IsNotExist(err) {
		t.Fatal("older peer caused legacy fallback publication")
	}
}

func TestGuardedCodexSyncRequiresPeerSupportWithoutLegacyFallback(t *testing.T) {
	local, remote := filepath.Join(t.TempDir(), "local"), filepath.Join(t.TempDir(), "remote")
	source := capturePeerProfile(t, writeCodexPeerProfile(t, local, map[string]string{"auth.json": codexPeerGrant("new", "family", "workspace", time.Now().Add(time.Hour))}))
	requests := make(chan peerMessage, 1)
	syncer := &Syncer{vaultPath: local, remoteVaultPath: remote, policy: NewPolicyResolver(map[string]string{"codex": "replicate"}, nil), peerDial: func(context.Context, *SSHClient) (io.ReadWriteCloser, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			request, _ := (&peerStream{connection: server}).receive()
			requests <- request
			// Earlier protocol-1 peers accept only Claude/Gemini credentials.
		}()
		return client, nil
	}}
	_, err := syncer.syncProfileOperation(context.Background(), nil, NewMachine("old-peer", "localhost"), ProfileRef{Provider: "codex", Profile: "work"})
	if !errors.Is(err, errPeerUnavailable) || source.Check() != nil {
		t.Fatalf("older peer did not request an update while preserving the source: %v", err)
	}
	request := <-requests
	if request.Version != 1 || request.Kind != "open" || request.Provider != "codex" || request.MetadataOnly {
		t.Fatal("Codex replication did not negotiate the guarded peer exchange")
	}
	if _, err := os.Stat(remote); !os.IsNotExist(err) {
		t.Fatal("older peer caused legacy fallback publication")
	}
	// Direct legacy helpers are fenced too, so an alternate caller cannot
	// accidentally regain per-file Codex credential publication.
	if err := syncer.pushProfile(nil, nil, "codex", "work", false); !errors.Is(err, errPeerUnavailable) {
		t.Fatal("legacy push accepted Codex credentials")
	}
	if err := syncer.pullProfile(nil, nil, "codex", "work", false); !errors.Is(err, errPeerUnavailable) {
		t.Fatal("legacy pull accepted Codex credentials")
	}
}

func TestSSHPeerSetupCancellationBoundsUnresponsivePeer(t *testing.T) {
	for _, phase := range []string{"session", "start", "stream"} {
		t.Run(phase, func(t *testing.T) {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := ssh.NewSignerFromKey(key)
			if err != nil {
				t.Fatal(err)
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				defer connection.Close()
				config := &ssh.ServerConfig{NoClientAuth: true}
				config.AddHostKey(signer)
				server, channels, requests, err := ssh.NewServerConn(connection, config)
				if err != nil {
					return
				}
				defer server.Close()
				go ssh.DiscardRequests(requests)
				for channel := range channels {
					if phase == "session" {
						continue
					}
					accepted, requests, err := channel.Accept()
					if err != nil {
						return
					}
					defer accepted.Close()
					for request := range requests {
						if phase == "stream" && request.Type == "exec" {
							_ = request.Reply(true, nil)
						}
					}
				}
			}()
			raw, err := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{User: "test", HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			client := &SSHClient{}
			client.client.Store(raw)
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			started := time.Now()
			connection, err := openSSHPeer(ctx, client)
			if phase == "stream" {
				if err != nil {
					t.Fatalf("stream setup failed: %v", err)
				}
				stop := closePeerOnCancellation(ctx, connection)
				_, err = connection.Write(bytes.Repeat([]byte("x"), 4<<20))
				stop()
				_ = connection.Close()
				if err == nil {
					t.Fatal("blocked write was not interrupted")
				}
			} else if err == nil {
				t.Fatal("unresponsive setup succeeded")
			}
			if time.Since(started) > 2*time.Second {
				t.Fatal("cancellation did not bound SSH")
			}
			if client.IsConnected() || client.Conn() != nil {
				t.Fatal("canceled SSH transport remains reusable")
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("SSH fixture did not close")
			}
		})
	}
}
func TestSSHPeerCancellationReconnectsForLaterProfiles(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyData, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "peer_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyData}), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverContext, stopServer := context.WithCancel(context.Background())
	serverConfig := &ssh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)
	missingDigest := capturePeerProfile(t, filepath.Join(t.TempDir(), "absent")).Digest()
	firstExec := make(chan struct{})
	var workers sync.WaitGroup
	workers.Add(1)
	go func() {
		defer workers.Done()
		for generation := 1; ; generation++ {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			workers.Add(1)
			go func(generation int) {
				defer workers.Done()
				defer connection.Close()
				stop := context.AfterFunc(serverContext, func() { _ = connection.Close() })
				defer stop()
				server, channels, requests, err := ssh.NewServerConn(connection, serverConfig)
				if err != nil {
					return
				}
				defer server.Close()
				go ssh.DiscardRequests(requests)
				for channel := range channels {
					accepted, requests, err := channel.Accept()
					if err != nil {
						return
					}
					func() {
						defer accepted.Close()
						for request := range requests {
							if request.Type != "exec" {
								_ = request.Reply(false, nil)
								continue
							}
							if generation == 1 {
								close(firstExec)
								continue
							}
							if request.Reply(true, nil) != nil {
								return
							}
							stream := &peerStream{connection: accepted}
							message, err := stream.receive()
							if err != nil || message.Kind != "open" {
								return
							}
							if stream.send(peerMessage{Kind: "snapshot", Snapshot: &peerSnapshot{Digest: missingDigest}}) != nil {
								return
							}
							if stream.send(peerMessage{Kind: "snapshot_end"}) != nil {
								return
							}
							message, err = stream.receive()
							if err == nil && message.Kind == "finish" {
								_ = stream.send(peerMessage{Kind: "result", OK: true})
							}
							return
						}
					}()
				}
			}(generation)
		}
	}()
	machine := NewMachine("retry-peer", "127.0.0.1")
	machine.Port = listener.Addr().(*net.TCPAddr).Port
	machine.SSHUser = "test"
	machine.SSHKeyPath = keyPath
	pool := NewConnectionPool(ConnectOptions{Timeout: time.Second, SkipHostKeyCheck: true})
	t.Cleanup(func() {
		stopServer()
		_ = listener.Close()
		pool.CloseAll()
		done := make(chan struct{})
		go func() { workers.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("SSH reconnect fixture did not stop")
		}
	})
	retired, err := pool.Get(machine)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	_, err = openSSHPeer(ctx, retired)
	cancel()
	if err == nil || retired.IsConnected() || pool.IsConnected(machine.ID) {
		t.Fatal("canceled transport remains reusable")
	}
	select {
	case <-firstExec:
	default:
		t.Fatal("fixture did not block the exec request")
	}
	syncer := &Syncer{pool: pool, vaultPath: filepath.Join(t.TempDir(), "local"), remoteVaultPath: "unused-vault", policy: NewPolicyResolver(map[string]string{"claude": string(ModeReplicate)}, nil)}
	retryContext, cancelRetry := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelRetry()
	// The per-machine loop still holds this retired local client variable.
	result, err := syncer.syncProfileOperation(retryContext, retired, machine, ProfileRef{Provider: "claude", Profile: "next"})
	if err != nil || result == nil || result.Error != nil || !result.Success {
		t.Fatalf("next profile did not reconnect: %v", err)
	}
	reconnected, err := pool.Get(machine)
	if err != nil || reconnected == retired || !reconnected.IsConnected() {
		t.Fatal("pool did not retain replacement")
	}
	previous := reconnected.Conn()
	if err := pool.Refresh(); err != nil {
		t.Fatal(err)
	}
	replacement := reconnected.Conn()
	if replacement == nil || replacement == previous {
		t.Fatal("fixture did not refresh transport")
	}
	_ = reconnected.invalidateTransport(previous)
	if reconnected.Conn() != replacement || !reconnected.IsConnected() {
		t.Fatal("late old abort retired new transport")
	}
	result, err = syncer.syncProfileOperation(retryContext, reconnected, machine, ProfileRef{Provider: "claude", Profile: "after-refresh"})
	if err != nil || result == nil || result.Error != nil || !result.Success {
		t.Fatalf("new generation unusable after stale abort: %v", err)
	}
}
func TestPeerStreamCancellationReleasesManagedLock(t *testing.T) {
	remote := filepath.Join(t.TempDir(), "remote")
	writePeerProfile(t, remote, "work", peerGrant("team", time.Now().Add(time.Hour)), "team", "meta.json")
	ctx, cancel := context.WithCancel(context.Background())
	connection, err := peerProcessDial(t, nil, nil)(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	stream := &peerStream{connection: connection}
	if err := stream.send(peerMessage{Kind: "open", Vault: remote, Provider: "claude", Profile: "work", MetadataOnly: true}); err != nil {
		t.Fatal(err)
	}
	message, err := stream.receive()
	if err != nil || message.Kind != "snapshot" {
		t.Fatalf("peer did not hold lease: %v", err)
	}
	cancel()
	_ = connection.Close()
	if err := authfile.NewVault(remote).WithMutationLock(func() error { return nil }); err != nil {
		t.Fatalf("canceled helper kept its lock: %v", err)
	}
}

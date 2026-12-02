package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/authfile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/profile"
	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/provider"
)

func TestProfileVerifyUsesTheSelectedIsolatedLogin(t *testing.T) {
	for _, tc := range []struct {
		name, tool, mode, outcome string
		status                    int
	}{
		{"accepted", "codex", "api-key", provider.VerificationAccepted, 200},
		{"rejected", "codex", "api-key", provider.VerificationRejected, 401},
		{"replaced", "codex", "api-key", provider.VerificationChanged, 200},
		{"timeout", "codex", "api-key", provider.VerificationInconclusive, 0},
		{"unsupported", "cursor", "oauth", provider.VerificationUnsupported, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CAAM_HOME", t.TempDir())
			t.Setenv("OPENAI_API_KEY", "synthetic-ambient")
			p, err := profile.NewStore(profile.DefaultStorePath()).Create(tc.tool, "work", tc.mode)
			if err != nil {
				t.Fatal(err)
			}
			saved := authfile.NewVault(authfile.DefaultVaultPath()).BackupPath(tc.tool, "work", "auth.json")
			if err := os.MkdirAll(filepath.Dir(saved), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(saved, []byte(`{"OPENAI_API_KEY":"synthetic-vault"}`), 0600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(p.CodexHomePath(), "auth.json")
			const credential = `{"auth_mode":"apikey","OPENAI_API_KEY":"synthetic-isolated"}`
			if err := os.WriteFile(path, []byte(credential), 0600); err != nil {
				t.Fatal(err)
			}
			calls := 0
			old := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = old })
			http.DefaultTransport = quotaTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodGet || r.URL.Host != "api.openai.com" || r.URL.Path != "/v1/models" ||
					r.Header.Get("Authorization") != "Bearer synthetic-isolated" {
					t.Fatal("probe did not use the selected isolated credential and endpoint")
				}
				if tc.name == "replaced" {
					// Atomically replace the registration, keeping its contents identical.
					data, err := os.ReadFile(p.MetaPath())
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p.MetaPath()+".next", data, 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(p.MetaPath()+".next", p.MetaPath()); err != nil {
						t.Fatal(err)
					}
				}
				if tc.name == "timeout" {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				return &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}"))}, nil
			})
			cmd := newProfileVerifyCommand()
			var output bytes.Buffer
			cmd.SetOut(&output)
			cmd.SetErr(io.Discard)
			limit := time.Second
			if tc.name == "timeout" {
				limit = 100 * time.Millisecond
			}
			cmd.SetArgs([]string{tc.tool, "work", "--json", "--timeout", limit.String()})
			err = cmd.ExecuteContext(context.Background())
			var rows []ValidationOutput
			if decodeErr := json.Unmarshal(output.Bytes(), &rows); decodeErr != nil || len(rows) != 1 {
				t.Fatalf("invalid result %q (%v, %v)", output.String(), decodeErr, err)
			}
			row := rows[0]
			if row.Source != "isolated" || row.Outcome != tc.outcome || row.Valid != (tc.name == "accepted") || (err == nil) != row.Valid {
				t.Fatalf("unexpected verification %+v, error %v", row, err)
			}
			if (calls == 0) != (tc.name == "unsupported") || calls > 1 || (tc.name == "timeout" && row.Code != "verification_timeout") {
				t.Fatalf("requests = %d, code = %s", calls, row.Code)
			}
			if strings.Contains(output.String(), "synthetic-") {
				t.Fatal("verification output exposed a credential")
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != credential {
				t.Fatal("verification changed the isolated credential")
			}
		})
	}
}

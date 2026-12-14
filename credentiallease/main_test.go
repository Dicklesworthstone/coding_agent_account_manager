package credentiallease

import (
	"os"
	"testing"

	"github.com/Dicklesworthstone/coding_agent_account_manager/internal/testutil"
)

// Keep saved-source integration tests away from real native credentials.
func TestMain(m *testing.M) {
	os.Exit(testutil.IsolatedMain(m))
}

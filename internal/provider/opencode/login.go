package opencode

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"time"
)

// Login opens the native interactive flow. A successful process exit alone
// does not establish which login was added, or even that the user signed in.
// Use public selectors only. Never export the user's existing credentials to
// distinguish a completed login from a canceled prompt.
func (a *Accounts) Login(ctx context.Context, integration string, in io.Reader, out, diagnostics io.Writer) (Account, error) {
	args := []string{"--standalone", "auth", "login"}
	if integration != "" {
		if !accountID.MatchString(integration) {
			return Account{}, errors.New("expected an exact OpenCode integration ID")
		}
		args = append(args, integration)
	}
	before, err := a.List(ctx)
	if err != nil {
		return Account{}, err
	}
	if err := a.check(); err != nil {
		return Account{}, err
	}
	// Unlike inventory reads, interactive login may need several minutes.
	// Follow the caller's lifetime and join the child before releasing the lease.
	cmd := exec.CommandContext(ctx, a.binary, args...)
	cmd.Dir, cmd.Env = a.home, a.env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, diagnostics
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	if ctx.Err() != nil {
		return Account{}, ctx.Err()
	}
	if err != nil {
		return Account{}, errors.New("OpenCode login did not complete, check the selected profile before retrying")
	}
	after, err := a.List(ctx)
	if err != nil {
		return Account{}, err
	}
	known := make(map[[2]string]Account, len(before))
	for _, row := range before {
		known[[2]string{row.Integration, row.ID}] = row
	}
	var added Account
	for _, row := range after {
		if row.ID == "" || row.NeedsAuth || row.Shared || row.Method == "external" ||
			(integration != "" && row.Integration != integration) {
			continue
		}
		prior, found := known[[2]string{row.Integration, row.ID}]
		if found && !prior.NeedsAuth {
			continue
		}
		if added.ID != "" {
			return Account{}, errors.New("multiple OpenCode logins changed, inspect the profile with caam opencode list")
		}
		added = row
	}
	if added.ID == "" {
		return Account{}, errors.New("OpenCode did not report a new or reconnected stored account, inspect the profile with caam opencode list")
	}
	return added, nil
}

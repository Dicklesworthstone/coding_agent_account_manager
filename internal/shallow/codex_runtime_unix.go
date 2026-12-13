//go:build unix

package shallow

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

func unlinkCodexRuntimeLink(dir *os.File, name string) error {
	// Never request AT_REMOVEDIR: another launcher may already have
	// detached this link and created its private directory in its place.
	err := unix.Unlinkat(int(dir.Fd()), name, 0)
	runtime.KeepAlive(dir)
	return err
}

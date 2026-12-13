//go:build !linux && !darwin && !windows

package fsutil

import (
	"errors"
	"os"
)

// RenameNoReplace fails closed because a check followed by os.Rename cannot guarantee no replacement.
// Platforms without an exclusive directory rename must leave both paths alone.
func RenameNoReplace(from, to string) error {
	return &os.LinkError{Op: "rename without replacement", Old: from, New: to, Err: errors.ErrUnsupported}
}

//go:build unix

package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/jusso-dev/bindii/internal/decision"
)

// actAsOwner makes a command run by root act as the user that the daemon runs
// as, going by who owns its files. Files that root creates there would be
// unreadable to the daemon. Call it when everything else has been read: there
// is no way back.
func actAsOwner(g *globalOptions, dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	st, err := os.Stat(filepath.Join(dir, decision.DBFile))
	if err != nil {
		st, err = os.Stat(dir) // the daemon has not run yet
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid == 0 {
		return nil
	}
	uid, gid := int(sys.Uid), int(sys.Gid)
	for _, change := range []func() error{
		func() error { return syscall.Setgroups([]int{gid}) },
		func() error { return syscall.Setgid(gid) },
		func() error { return syscall.Setuid(uid) },
	} {
		err := change()
		if errors.Is(err, syscall.EPERM) {
			// A container whose root may not change users.
			g.warn(fmt.Sprintf("cannot act as the owner of %s (user %d); files written now may be unreadable to the daemon", dir, uid))
			return nil
		}
		if err != nil {
			return fmt.Errorf("acting as the owner of %s: %w", dir, err)
		}
	}
	return nil
}

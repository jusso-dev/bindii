//go:build !windows

package admin

import (
	"os"
	"syscall"
)

func hasGroup(fi os.FileInfo, gid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Gid) == gid
}

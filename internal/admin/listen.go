package admin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// ListenSocket listens on a Unix socket with mode 0660, owned by group
// when set. A stale socket from an earlier run is replaced; anything else
// at the path is refused. The socket is bound inside a private (0700)
// directory, given its final owner and mode there, and only then renamed
// into place, so it is never reachable with looser permissions.
func ListenSocket(ctx context.Context, path, group string) (net.Listener, error) {
	dir := filepath.Dir(path)
	_, statErr := os.Stat(dir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		// Only a socket that refuses connections is left over from a
		// crash; any other dial failure (permissions, a cancelled start)
		// may hide a live daemon, so the socket is left alone.
		var d net.Dialer
		c, err := d.DialContext(ctx, "unix", path)
		if err == nil {
			_ = c.Close()
			return nil, fmt.Errorf("%s is in use by another process", path)
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("%s exists and its state is unknown (%w); remove it if no daemon is running", path, err)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	gid := -1
	if group != "" {
		g, err := lookupGroup(group)
		if err != nil {
			return nil, err
		}
		gid = g
	}
	// A directory Bindii created (now, or on an earlier start: it then
	// carries the marker) is given mode 0750, explicitly so the umask
	// cannot leave it 0700, and the socket group. A directory the operator
	// made (for example systemd's RuntimeDirectory) is left as they set it.
	marker := filepath.Join(dir, ".bindii-created")
	if errors.Is(statErr, fs.ErrNotExist) {
		if f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE, 0o600); err == nil { // #nosec G304 -- fixed name in our directory
			_ = f.Close()
		}
	}
	if _, err := os.Stat(marker); err == nil {
		if gid >= 0 {
			if err := os.Chown(dir, -1, gid); err != nil {
				return nil, fmt.Errorf("set group of %s: %w", dir, err)
			}
		}
		if err := os.Chmod(dir, 0o750); err != nil { // #nosec G302 -- group traversal is required
			return nil, err
		}
	}
	tmp, err := os.MkdirTemp(dir, ".bindii-admin-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	tpath := filepath.Join(tmp, "s")
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", tpath)
	if err != nil {
		return nil, err
	}
	ul := ln.(*net.UnixListener)
	ul.SetUnlinkOnClose(false)
	fail := func(err error) (net.Listener, error) {
		_ = ul.Close()
		return nil, err
	}
	if gid >= 0 {
		if err := os.Chown(tpath, -1, gid); err != nil {
			return fail(fmt.Errorf("set group of %s: %w", path, err))
		}
	}
	if err := os.Chmod(tpath, 0o660); err != nil { // #nosec G302 -- group access is the access control
		return fail(err)
	}
	if err := os.Rename(tpath, path); err != nil {
		return fail(err)
	}
	own, err := os.Lstat(path)
	if err != nil {
		return fail(err)
	}
	return &socketListener{UnixListener: ul, path: path, own: own}, nil
}

// socketListener removes the socket file when closed, unless another
// process has put its own socket there since.
type socketListener struct {
	*net.UnixListener
	path string
	own  os.FileInfo
}

func (l *socketListener) Close() error {
	err := l.UnixListener.Close()
	if cur, serr := os.Lstat(l.path); serr == nil && os.SameFile(cur, l.own) {
		_ = os.Remove(l.path)
	}
	return err
}

func lookupGroup(name string) (int, error) {
	if n, err := strconv.Atoi(name); err == nil {
		return n, nil
	}
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, fmt.Errorf("admin.socket_group: %w", err)
	}
	return strconv.Atoi(g.Gid)
}

// tightenSecret makes path mode 0600 when group or other can access it.
// When it cannot be changed (a read-only mount, or a file owned by
// someone else), a file readable by group only is accepted: a Kubernetes
// Secret mounted with fsGroup is 0440, readable by the pod's own group on
// a read-only filesystem. A file readable by others is always refused.
func tightenSecret(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	perm := fi.Mode().Perm()
	if perm&0o077 == 0 {
		return nil
	}
	err = os.Chmod(path, 0o600)
	if err == nil {
		return nil
	}
	if perm&0o007 != 0 {
		return fmt.Errorf("readable by others (mode %#o) and cannot be tightened: %w", perm, err)
	}
	return nil
}

// LoadOrCreateToken reads the admin token, creating a random one (mode
// 0600) when the file does not exist.
func LoadOrCreateToken(path string) (string, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator configured path
	if err == nil {
		// The token is a credential: never leave it readable by others,
		// even if it was written by hand with a looser mode (see
		// tightenSecret for read-only mounted secrets).
		if err := tightenSecret(path); err != nil {
			return "", fmt.Errorf("%s: %w", path, err)
		}
		tok := strings.TrimSpace(string(b))
		if len(tok) < 16 {
			return "", fmt.Errorf("%s: the admin token must be at least 16 characters", path)
		}
		return tok, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	tok := "bda_" + hex.EncodeToString(raw)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator configured path
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return LoadOrCreateToken(path)
		}
		return "", err
	}
	_, werr := fmt.Fprintln(f, tok)
	if cerr := f.Close(); werr != nil || cerr != nil {
		_ = os.Remove(path)
		return "", errors.Join(werr, cerr)
	}
	return tok, nil
}

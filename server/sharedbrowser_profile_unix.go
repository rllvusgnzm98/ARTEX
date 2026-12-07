//go:build unix

package server

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// sharedBrowserStaleLockFiles are Chromium profile lock/port entries cleared
// inside the scope directory before relaunching.
var sharedBrowserStaleLockFiles = []string{
	"SingletonLock",
	"SingletonSocket",
	"SingletonCookie",
	"DevToolsActivePort",
}

// prepareSharedBrowserProfileDir creates and secures the isolated profile
// directory <root>/<scope> without walking children or following symlinks.
//
// Security:
//   - Both <root> and <scope> are opened with O_RDONLY|O_DIRECTORY|O_NOFOLLOW
//     (and <scope> relative to rootFD via openat), so a planted symlink at
//     <root> or <scope> is rejected with ELOOP before any chmod or unlinkat.
//   - Permissions are hardened on the verified scope directory descriptor via
//     fchmod (0700), never via filepath.Walk over child entries.
//   - Stale Chromium lock files are removed via unlinkat on scopeFD.
func prepareSharedBrowserProfileDir(root, scope string) (string, error) {
	scope = sanitizeProfileScope(scope)
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", err
	}
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("open profile root %q: %w", root, err)
	}
	defer unix.Close(rootFD)

	if err := unix.Mkdirat(rootFD, scope, 0o700); err != nil && !errors.Is(err, syscall.EEXIST) && !errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("mkdir scope %q: %w", scope, err)
	}
	scopeFD, err := unix.Openat(rootFD, scope, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("open profile scope %q (symlink refused): %w", scope, err)
	}
	defer unix.Close(scopeFD)

	if err := unix.Fchmod(scopeFD, 0o700); err != nil {
		return "", fmt.Errorf("chmod profile scope %q: %w", scope, err)
	}

	// Remove stale lock files relative to the verified scopeFD (never via
	// path-based os.Remove that could traverse an intermediate symlink).
	for _, f := range sharedBrowserStaleLockFiles {
		_ = unix.Unlinkat(scopeFD, f, 0)
	}
	return filepath.Join(root, scope), nil
}

//go:build unix

package anchor

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// othersWrite is the permission bits that let someone other than a directory's owner change it.
const othersWrite fs.FileMode = 0o022

// checkOwnerOnly returns ErrShared when an account other than the caller's can change the directory dir.
func checkOwnerOnly(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !ownedBy(info, os.Geteuid()) {
		return fmt.Errorf("%w: %s belongs to another account", ErrShared, dir)
	}
	if perm := info.Mode().Perm(); perm&othersWrite != 0 {
		return fmt.Errorf("%w: %s has mode %04o, which lets its group or everyone write to it", ErrShared, dir, perm)
	}

	return nil
}

// ownedBy reports whether the account with the user ID uid owns the file that info describes.
func ownedBy(info fs.FileInfo, uid int) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)

	return ok && int(stat.Uid) == uid
}

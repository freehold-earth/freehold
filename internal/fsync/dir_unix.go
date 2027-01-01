//go:build unix

package fsync

import (
	"errors"
	"os"
	"syscall"
)

// Dir returns once the entries of the directory dir are on disk.
// NOTE: It returns nil on storage that cannot put a directory on disk, so the entries may not be on disk there.
func Dir(dir string) error {
	opened, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = opened.Sync()
	if unsupported(err) {
		err = nil
	}

	return errors.Join(err, opened.Close())
}

// unsupported reports whether err says that the storage cannot put a directory on disk.
func unsupported(err error) bool {
	return errors.Is(err, syscall.EINVAL) || errors.Is(err, errors.ErrUnsupported)
}

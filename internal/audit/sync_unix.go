//go:build unix

package audit

import (
	"errors"
	"os"
	"syscall"
)

// syncDir returns once the entries of the directory dir are on disk.
// NOTE: It returns nil on storage that cannot put a directory on disk, so the entries may not be on disk there.
func syncDir(dir string) error {
	opened, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = opened.Sync()
	if syncUnsupported(err) {
		err = nil
	}

	return errors.Join(err, opened.Close())
}

// syncRecord returns once the record is on disk, where file is the record open for reading.
func syncRecord(_ string, file *os.File) error {
	return file.Sync()
}

// syncUnsupported reports whether err says that the storage cannot put a directory on disk.
func syncUnsupported(err error) bool {
	return errors.Is(err, syscall.EINVAL) || errors.Is(err, errors.ErrUnsupported)
}

package audit

import (
	"errors"
	"os"
)

// syncDir does nothing and returns nil.
// NOTE: Windows cannot put a directory on disk through a handle, so the entries of dir may not be on disk.
func syncDir(string) error {
	return nil
}

// syncRecord returns once the record at path is on disk.
// Windows puts a file on disk only through a handle that may write to it, so it opens one.
func syncRecord(path string, _ *os.File) error {
	writable, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}

	return errors.Join(writable.Sync(), writable.Close())
}

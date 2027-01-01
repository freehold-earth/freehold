package audit

import (
	"errors"
	"os"
)

// syncRecord returns once the record at path is on disk.
// Windows puts a file on disk only through a handle that may write to it, so it opens one.
func syncRecord(path string, _ *os.File) error {
	writable, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}

	return errors.Join(writable.Sync(), writable.Close())
}

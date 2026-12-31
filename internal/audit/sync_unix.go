//go:build unix

package audit

import (
	"errors"
	"os"
)

// syncDir returns once the entries of the directory dir are on disk.
func syncDir(dir string) error {
	opened, err := os.Open(dir)
	if err != nil {
		return err
	}

	return errors.Join(opened.Sync(), opened.Close())
}

// syncRecord returns once the record is on disk, where file is the record open for reading.
func syncRecord(_ string, file *os.File) error {
	return file.Sync()
}

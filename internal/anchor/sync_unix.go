//go:build unix

package anchor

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

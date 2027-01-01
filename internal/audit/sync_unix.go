//go:build unix

package audit

import "os"

// syncRecord returns once the record is on disk, where file is the record open for reading.
func syncRecord(_ string, file *os.File) error {
	return file.Sync()
}

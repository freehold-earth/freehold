//go:build unix

package anchor

import (
	"errors"
	"os"
	"syscall"
)

// openLock opens the file at path, making it when it is not there, and takes the lock on it.
// The lock ends when the file is closed, and so when the process ends.
// It returns ErrLocked when the lock is held.
func openLock(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, ownerOnly)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.Join(ErrLocked, file.Close())
		}

		return nil, errors.Join(&os.PathError{Op: "lock", Path: path, Err: err}, file.Close())
	}

	return file, nil
}

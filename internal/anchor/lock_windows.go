package anchor

import (
	"errors"
	"os"
	"syscall"
)

// errSharingViolation is the Windows error for opening a file that another handle does not share.
const errSharingViolation = syscall.Errno(32)

// openLock opens the file at path, making it when it is not there, and takes the lock on it.
// The lock ends when the file is closed, and so when the process ends.
// It returns ErrLocked when the lock is held.
func openLock(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// A share mode of zero lets no other handle open the file, which is the lock.
	handle, err := syscall.CreateFile(
		name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0,
	)
	if errors.Is(err, errSharingViolation) {
		return nil, ErrLocked
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	return os.NewFile(uintptr(handle), path), nil
}

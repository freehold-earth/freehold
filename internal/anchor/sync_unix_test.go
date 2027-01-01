//go:build unix

package anchor

import (
	"errors"
	"fmt"
	"io/fs"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSyncUnsupported(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "an argument the storage does not take", err: &fs.PathError{Op: "sync", Path: "dir", Err: syscall.EINVAL}, want: true},
		{name: "an operation the storage lacks", err: &fs.PathError{Op: "sync", Path: "dir", Err: syscall.ENOTSUP}, want: true},
		{name: "a wrapped unsupported operation", err: fmt.Errorf("sync: %w", errors.ErrUnsupported), want: true},
		{name: "a failed write", err: &fs.PathError{Op: "sync", Path: "dir", Err: syscall.EIO}},
		{name: "no access", err: &fs.PathError{Op: "sync", Path: "dir", Err: syscall.EACCES}},
		{name: "no error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, syncUnsupported(tc.err))
		})
	}
}

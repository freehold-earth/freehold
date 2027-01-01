//go:build unix

package anchor

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOwnedBy(t *testing.T) {
	info, err := os.Stat(t.TempDir())
	require.NoError(t, err)

	require.True(t, ownedBy(info, os.Geteuid()))
	require.False(t, ownedBy(info, os.Geteuid()+1))
}

package anchor

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/freehold-earth/freehold/internal/audit"
)

func TestOpenStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "batches")

	store, err := OpenStore(dir)
	require.NoError(t, err)
	t.Cleanup(func() { testClosed(t, store) })

	// Windows does not keep these permissions.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(dir)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	}

	t.Run("a directory named with a trailing separator", func(t *testing.T) {
		named := filepath.Join(t.TempDir(), "batches")
		other, err := OpenStore(named + string(filepath.Separator))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, other.Close()) })

		batch, err := NewBatch(randomStream(t, 1), nil)
		require.NoError(t, err)
		name, err := other.Add(batch, audit.Position{})
		require.NoError(t, err)
		require.DirExists(t, filepath.Join(named, name))
	})

	t.Run("a directory that others can change", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows does not keep these permissions")
		}
		for _, tc := range []struct {
			name string
			mode os.FileMode
			want error
		}{
			{name: "the group can write", mode: 0o720, want: ErrShared},
			{name: "everyone can write", mode: 0o702, want: ErrShared},
			{name: "others can only read", mode: 0o755},
		} {
			t.Run(tc.name, func(t *testing.T) {
				named := filepath.Join(t.TempDir(), "batches")
				require.NoError(t, os.Mkdir(named, 0o700))
				// Chmod is not subject to the umask.
				require.NoError(t, os.Chmod(named, tc.mode))

				other, err := OpenStore(named)
				if tc.want != nil {
					require.ErrorIs(t, err, tc.want)
					require.NoFileExists(t, filepath.Join(named, lockFile))

					return
				}
				require.NoError(t, err)
				require.NoError(t, other.Close())
			})
		}
	})

	t.Run("a directory whose parent cannot be synced", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("these permissions do not bind on Windows or for root")
		}
		parent := filepath.Join(t.TempDir(), "kept")
		require.NoError(t, os.Mkdir(parent, 0o700))
		there := filepath.Join(parent, "there")
		other, err := OpenStore(there)
		require.NoError(t, err)
		require.NoError(t, other.Close())
		// The owner can use a directory in parent and cannot open parent to sync it.
		require.NoError(t, os.Chmod(parent, 0o300))
		t.Cleanup(func() { require.NoError(t, os.Chmod(parent, 0o700)) })

		for _, named := range []string{there, filepath.Join(parent, "new")} {
			_, err := OpenStore(named)
			require.ErrorIs(t, err, fs.ErrPermission)
			require.ErrorContains(t, err, parent)
		}
	})

	t.Run("a file named as the next batch", func(t *testing.T) {
		named := filepath.Join(t.TempDir(), "batches")
		other, err := OpenStore(named)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, other.Close()) })
		require.NoError(t, os.WriteFile(filepath.Join(named, "000001"), nil, 0o600))

		_, err = other.ReadTo()
		require.ErrorIs(t, err, ErrSaved)
		batch, err := NewBatch(randomStream(t, 1), nil)
		require.NoError(t, err)
		_, err = other.Add(batch, audit.Position{})
		require.ErrorIs(t, err, ErrSaved)
	})

	t.Run("a store that was closed", func(t *testing.T) {
		other, err := OpenStore(filepath.Join(t.TempDir(), "batches"))
		require.NoError(t, err)
		require.NoError(t, other.Close())

		_, err = other.ReadTo()
		require.ErrorIs(t, err, os.ErrClosed)
		batch, err := NewBatch(randomStream(t, 1), nil)
		require.NoError(t, err)
		_, err = other.Add(batch, audit.Position{})
		require.ErrorIs(t, err, os.ErrClosed)
		require.ErrorIs(t, other.Close(), os.ErrClosed)
	})

	t.Run("a directory whose parent is not there", func(t *testing.T) {
		other, err := OpenStore(filepath.Join(t.TempDir(), "none", "batches"))
		require.ErrorIs(t, err, os.ErrNotExist)
		require.Nil(t, other)
	})

	t.Run("a directory another store holds", func(t *testing.T) {
		other, err := OpenStore(dir)
		require.ErrorIs(t, err, ErrLocked)
		require.Nil(t, other)
	})

	t.Run("a directory a store has let go of", func(t *testing.T) {
		require.NoError(t, store.Close())

		other, err := OpenStore(dir)
		require.NoError(t, err)
		require.NoError(t, other.Close())
	})

	t.Run("a path that is a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(path, nil, 0o600))

		other, err := OpenStore(path)
		require.Error(t, err)
		require.Nil(t, other)
	})
}

func TestOpenStore_Staging(t *testing.T) {
	dir := t.TempDir()
	unfinished := filepath.Join(dir, ".batch-1234")
	require.NoError(t, os.Mkdir(unfinished, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(unfinished, privateFile), []byte("secret"), 0o600))
	note := filepath.Join(dir, "README")
	require.NoError(t, os.WriteFile(note, nil, 0o600))
	// A file is not a staging directory, whatever its name.
	kept := filepath.Join(dir, ".batch-backup")
	require.NoError(t, os.WriteFile(kept, nil, 0o600))

	store, err := OpenStore(dir)
	require.NoError(t, err)
	require.NoError(t, store.Close())

	require.NoDirExists(t, unfinished)
	require.FileExists(t, note)
	require.FileExists(t, kept)
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	require.NoError(t, err)
	t.Cleanup(func() { testClosed(t, store) })

	readTo, err := store.ReadTo()
	require.NoError(t, err)
	require.Equal(t, audit.Position{}, readTo)

	first, err := NewBatch(randomStream(t, 1), signedReceipts(t, 2))
	require.NoError(t, err)
	second, err := NewBatch(randomStream(t, 2), nil)
	require.NoError(t, err)
	// An entry that no store wrote is not a batch.
	require.NoError(t, os.Mkdir(filepath.Join(dir, "7"), 0o700))

	name, err := store.Add(first, audit.Position{Offset: 10, LineHash: "aa"})
	require.NoError(t, err)
	require.Equal(t, "000001", name)
	readTo, err = store.ReadTo()
	require.NoError(t, err)
	require.Equal(t, audit.Position{Offset: 10, LineHash: "aa"}, readTo)

	name, err = store.Add(second, audit.Position{Offset: 25, LineHash: "bb"})
	require.NoError(t, err)
	require.Equal(t, "000002", name)

	// Another store on the directory finds what the first one added.
	require.NoError(t, store.Close())
	store, err = OpenStore(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	readTo, err = store.ReadTo()
	require.NoError(t, err)
	require.Equal(t, audit.Position{Offset: 25, LineHash: "bb"}, readTo)

	loaded, _, err := Load(filepath.Join(dir, "000001"))
	require.NoError(t, err)
	require.Equal(t, first, loaded)
	loaded, _, err = Load(filepath.Join(dir, "000002"))
	require.NoError(t, err)
	require.Equal(t, second.Record(), loaded.Record())

	t.Run("a newest batch that is not whole", func(t *testing.T) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "000002", leavesFile), []byte{0xa0}, 0o600))

		_, err := store.ReadTo()
		require.ErrorIs(t, err, ErrSaved)

		// The next batch is not given the place of one that could not be read.
		third, err := NewBatch(randomStream(t, 3), nil)
		require.NoError(t, err)
		name, err := store.Add(third, audit.Position{})
		require.NoError(t, err)
		require.Equal(t, "000003", name)
	})
}

// testClosed closes store, which the test may have closed already.
func testClosed(t *testing.T, store *Store) {
	t.Helper()

	if err := store.Close(); err != nil {
		require.ErrorIs(t, err, os.ErrClosed)
	}
}

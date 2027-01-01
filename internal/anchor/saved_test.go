package anchor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/freehold-earth/freehold/internal/audit"
)

func TestBatch_Save(t *testing.T) {
	receipts := signedReceipts(t, 5)
	batch, err := NewBatch(randomStream(t, 3), receipts)
	require.NoError(t, err)
	readTo := audit.Position{Offset: 4096, LineHash: strings.Repeat("ab", sha256.Size)}
	parent := t.TempDir()
	dir := filepath.Join(parent, "000001")

	require.NoError(t, batch.Save(dir, readTo))

	loaded, loadedTo, err := Load(dir)
	require.NoError(t, err)
	require.Equal(t, batch, loaded)
	require.Equal(t, readTo, loadedTo)

	// A proof from the loaded batch is a proof for the receipt.
	proof, err := loaded.Proof(nameOf(t, receipts[4]), anchored(t, batch))
	require.NoError(t, err)
	_, err = Check(proof, receipts[4])
	require.NoError(t, err)

	// The leaves are the standard document, and nothing is left beside the directory.
	document := testFile(t, dir, leavesFile)
	require.Equal(t, leavesList(batch.leaves), document)
	entries, err := os.ReadDir(parent)
	require.NoError(t, err)
	require.Len(t, entries, 1)

	// Only the owner can read what was written.
	// Windows does not keep these permissions.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(dir)
		require.NoError(t, err)
		require.Equal(t, fs.FileMode(0o700), info.Mode().Perm())
		for _, name := range []string{leavesFile, privateFile} {
			info, err := os.Stat(filepath.Join(dir, name))
			require.NoError(t, err)
			require.Equal(t, fs.FileMode(0o600), info.Mode().Perm())
		}
	}

	t.Run("a directory that exists", func(t *testing.T) {
		other, err := NewBatch(randomStream(t, 4), receipts)
		require.NoError(t, err)

		require.ErrorIs(t, other.Save(dir, readTo), fs.ErrExist)

		require.Equal(t, document, testFile(t, dir, leavesFile))
		entries, err := os.ReadDir(parent)
		require.NoError(t, err)
		require.Len(t, entries, 1)
	})

	t.Run("a directory named with a trailing separator", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "000001")

		require.NoError(t, batch.Save(dir+string(filepath.Separator), audit.Position{}))

		loaded, _, err := Load(dir)
		require.NoError(t, err)
		require.Equal(t, batch, loaded)
	})

	t.Run("a place that is none in an audit record", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "000001")

		require.Error(t, batch.Save(dir, audit.Position{Offset: -1}))
		require.Error(t, batch.Save(dir, audit.Position{Offset: 7}))

		require.NoDirExists(t, dir)
	})

	t.Run("no receipts", func(t *testing.T) {
		empty, err := NewBatch(randomStream(t, 5), nil)
		require.NoError(t, err)
		dir := filepath.Join(t.TempDir(), "000001")

		require.NoError(t, empty.Save(dir, audit.Position{}))

		loaded, loadedTo, err := Load(dir)
		require.NoError(t, err)
		require.Equal(t, empty.leaves, loaded.leaves)
		require.Empty(t, loaded.placed)
		require.Zero(t, loadedTo)
	})
}

func TestLeavesList_Refused(t *testing.T) {
	var file struct {
		Vectors []struct {
			Name     string `json:"name"`
			Document string `json:"cbor_hex"`
		} `json:"vectors"`
	}
	label309(t, "merkle/leaves-list-negative.json", &file)
	require.NotEmpty(t, file.Vectors)

	for _, tc := range file.Vectors {
		t.Run(tc.Name, func(t *testing.T) {
			_, err := readLeavesList(unhex(t, tc.Document))
			require.ErrorIs(t, err, errMalformed)
		})
	}

	good := leavesList(digests(t, []string{strings.Repeat("11", sha256.Size), strings.Repeat("22", sha256.Size)}))
	_, err := readLeavesList(good)
	require.NoError(t, err)
	others := map[string][]byte{
		"nothing":                       nil,
		"a document cut short":          good[:len(good)-1],
		"bytes after the document":      append(append([]byte{}, good...), 0),
		"a map with no stated length":   append(append([]byte{0xbf}, good[1:]...), 0xff),
		"a key that is not text":        append([]byte{0xa1, 0x01}, good[6:]...),
		"a leaf count in a longer form": append(append([]byte{}, good[:len(good)-1]...), 0x18, 0x02),
	}
	for name, document := range others {
		t.Run(name, func(t *testing.T) {
			_, err := readLeavesList(document)
			require.ErrorIs(t, err, errMalformed)
		})
	}
}

func TestLeavesList_Vectors(t *testing.T) {
	var file struct {
		Vectors []struct {
			Name   string   `json:"name"`
			Root   string   `json:"root"`
			Leaves []string `json:"leaves"`
			Plain  string   `json:"cbor_hex_no_leaf_alg"`
			Noted  string   `json:"cbor_hex_with_leaf_alg"`
		} `json:"vectors"`
	}
	label309(t, "merkle/leaves-list-kat.json", &file)
	require.NotEmpty(t, file.Vectors)

	for _, tc := range file.Vectors {
		t.Run(tc.Name, func(t *testing.T) {
			leaves := digests(t, tc.Leaves)
			require.Equal(t, digest(t, tc.Root), treeRoot(leaves))

			require.Equal(t, tc.Plain, hex.EncodeToString(leavesList(leaves)))

			read, err := readLeavesList(unhex(t, tc.Plain))
			require.NoError(t, err)
			require.Equal(t, leaves, read)

			// A document with the optional note on how its leaves were made is not what Save writes.
			_, err = readLeavesList(unhex(t, tc.Noted))
			require.ErrorIs(t, err, errMalformed)
		})
	}
}

func TestLoad_Refused(t *testing.T) {
	receipts := signedReceipts(t, 3)
	batch, err := NewBatch(randomStream(t, 3), receipts)
	require.NoError(t, err)
	other, err := NewBatch(randomStream(t, 4), receipts)
	require.NoError(t, err)
	// A padding leaf is changed, so the list is a valid document that the secret does not explain.
	padded := append([][sha256.Size]byte{}, batch.leaves...)
	held := map[uint32]bool{}
	for _, placed := range batch.placed {
		held[placed.position] = true
	}
	for position := range padded {
		if !held[uint32(position)] {
			padded[position][0] ^= 1
			break
		}
	}

	second := batch.placed[1]
	cases := []struct {
		name    string
		leaves  []byte
		private func(saved *savedBatch)
		raw     func(private string) string
	}{
		{name: "the leaves of another batch", leaves: leavesList(other.leaves)},
		{
			name:   "a padding leaf the secret does not give",
			leaves: leavesList(padded),
			private: func(saved *savedBatch) {
				root := treeRoot(padded)
				saved.Root = hex.EncodeToString(root[:])
			},
		},
		{name: "leaves that are no document", leaves: []byte{0xa0}},
		{name: "another version", private: func(saved *savedBatch) { saved.Version = 2 }},
		{name: "another root", private: func(saved *savedBatch) { saved.Root = strings.Repeat("00", sha256.Size) }},
		{name: "another leaf count", private: func(saved *savedBatch) { saved.LeafCount = 2048 }},
		{name: "another secret", private: func(saved *savedBatch) { saved.Secret = strings.Repeat("00", secretSize) }},
		{name: "a secret that is too short", private: func(saved *savedBatch) { saved.Secret = "00" }},
		{name: "a receipt at a place outside the batch", private: func(saved *savedBatch) {
			saved.Receipts[0].Position = uint32(len(batch.leaves))
		}},
		{name: "two receipts at one place", private: func(saved *savedBatch) {
			saved.Receipts[0].Position = second.position
		}},
		{name: "two receipts with one name", private: func(saved *savedBatch) {
			saved.Receipts[0].Name = hex.EncodeToString(second.name[:])
		}},
		{name: "a name that is too short", private: func(saved *savedBatch) {
			saved.Receipts[0].Name = saved.Receipts[0].Name[:16]
		}},
		{name: "a salt that is too short", private: func(saved *savedBatch) {
			saved.Receipts[0].Salt = saved.Receipts[0].Salt[:16]
		}},
		{name: "a place before the audit record", private: func(saved *savedBatch) { saved.ReadTo.Offset = -1 }},
		{name: "a place with no line named", private: func(saved *savedBatch) { saved.ReadTo.Offset = 7 }},
		{name: "an empty object", raw: func(string) string { return "{}\n" }},
		{name: "a file that is not JSON", raw: func(private string) string { return private[1:] }},
		{name: "a member that is not written", raw: func(private string) string {
			return strings.Replace(private, `{"version"`, `{"note":1,"version"`, 1)
		}},
		{name: "hex in capital letters", raw: func(private string) string {
			secret := hex.EncodeToString(batch.secret[:])
			return strings.Replace(private, secret, strings.ToUpper(secret), 1)
		}},
		{name: "no line ending", raw: func(private string) string { return strings.TrimSuffix(private, "\n") }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "000001")
			require.NoError(t, batch.Save(dir, audit.Position{}))
			if tc.leaves != nil {
				require.NoError(t, os.WriteFile(filepath.Join(dir, leavesFile), tc.leaves, 0o600))
			}
			private := string(testFile(t, dir, privateFile))
			if tc.private != nil {
				var saved savedBatch
				require.NoError(t, json.Unmarshal([]byte(private), &saved))
				tc.private(&saved)
				edited, err := saved.encode()
				require.NoError(t, err)
				private = string(edited)
			}
			if tc.raw != nil {
				edited := tc.raw(private)
				require.NotEqual(t, private, edited)
				private = edited
			}
			require.NoError(t, os.WriteFile(filepath.Join(dir, privateFile), []byte(private), 0o600))

			loaded, _, err := Load(dir)
			require.ErrorIs(t, err, ErrSaved)
			require.Nil(t, loaded)
		})
	}

	t.Run("no directory", func(t *testing.T) {
		_, _, err := Load(filepath.Join(t.TempDir(), "000001"))
		require.ErrorIs(t, err, fs.ErrNotExist)
	})
}

// testFile returns the content of the file name in dir.
func testFile(t *testing.T, dir string, name string) []byte {
	t.Helper()

	content, err := os.ReadFile(filepath.Join(dir, name))
	require.NoError(t, err)

	return content
}

package anchor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRootFromPath_Refused(t *testing.T) {
	leaves := make([][sha256.Size]byte, 7)
	for i := range leaves {
		leaves[i] = sha256.Sum256([]byte{byte(i)})
	}
	want := treeRoot(leaves)
	good := treePath(leaves, 4)

	tests := map[string]struct {
		index uint64
		path  [][sha256.Size]byte
		size  uint64
	}{
		"a path with a hash too many": {index: 4, size: 7, path: append(treePath(leaves, 4), [sha256.Size]byte{})},
		"a path with a hash too few":  {index: 4, size: 7, path: good[:len(good)-1]},
		"a path with a changed hash":  {index: 4, size: 7, path: [][sha256.Size]byte{good[0], {1}, good[2]}},
		"an index past the tree":      {index: 7, size: 7, path: good},
		"an empty tree":               {index: 0, size: 0, path: nil},
		"another leaf's index":        {index: 5, size: 7, path: good},
		"a smaller tree":              {index: 4, size: 6, path: good},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, ok := rootFromPath(leaves[4], tc.index, tc.size, tc.path)
			require.False(t, ok && got == want)
		})
	}

	got, ok := rootFromPath(leaves[4], 4, 7, good)
	require.True(t, ok)
	require.Equal(t, want, got)
}

func TestTree_CertificateVectors(t *testing.T) {
	var file struct {
		Vectors []struct {
			Expected struct {
				InclusionPath []string `json:"inclusion_path"`
				Leaf          string   `json:"leaf"`
				Root          string   `json:"root"`
			} `json:"expected"`
			Input struct {
				Leaves []string `json:"leaves"`
				Target struct {
					Index int `json:"index"`
				} `json:"target"`
				TreeSize uint64 `json:"tree_size"`
			} `json:"input"`
			Name string `json:"name"`
		} `json:"vectors"`
	}
	label309(t, "certificate/inclusion-certificate-kat.json", &file)
	require.NotEmpty(t, file.Vectors)

	for _, tc := range file.Vectors {
		t.Run(tc.Name, func(t *testing.T) {
			leaves := digests(t, tc.Input.Leaves)
			index := tc.Input.Target.Index

			require.Equal(t, digest(t, tc.Expected.Root), treeRoot(leaves))
			require.Equal(t, digest(t, tc.Expected.Leaf), leaves[index])
			require.Equal(t, digests(t, tc.Expected.InclusionPath), treePath(leaves, index))
		})
	}
}

func TestTree_InclusionVectors(t *testing.T) {
	var file struct {
		Trees []struct {
			Inclusions []struct {
				Index int      `json:"index"`
				Leaf  string   `json:"leaf"`
				Proof []string `json:"proof"`
			} `json:"inclusions"`
			Leaves   []string `json:"leaves"`
			Name     string   `json:"name"`
			Root     string   `json:"root"`
			TreeSize uint64   `json:"tree_size"`
		} `json:"trees"`
	}
	label309(t, "merkle/rfc9162-sha256-inclusion-proof-kat.json", &file)
	require.NotEmpty(t, file.Trees)

	for _, tc := range file.Trees {
		t.Run(tc.Name, func(t *testing.T) {
			leaves := digests(t, tc.Leaves)
			root := digest(t, tc.Root)
			require.Len(t, tc.Inclusions, len(leaves))

			for _, inclusion := range tc.Inclusions {
				path := digests(t, inclusion.Proof)
				require.Equal(t, path, treePath(leaves, inclusion.Index))

				got, ok := rootFromPath(digest(t, inclusion.Leaf), uint64(inclusion.Index), tc.TreeSize, path)
				require.True(t, ok)
				require.Equal(t, root, got)
			}
		})
	}
}

func TestTreeRoot_Vectors(t *testing.T) {
	var file struct {
		Vectors []struct {
			Leaves []string `json:"leaves"`
			Name   string   `json:"name"`
			Root   string   `json:"root"`
		} `json:"vectors"`
	}
	label309(t, "merkle/rfc9162-sha256-root-kat.json", &file)
	require.NotEmpty(t, file.Vectors)

	for _, tc := range file.Vectors {
		t.Run(tc.Name, func(t *testing.T) {
			require.Equal(t, digest(t, tc.Root), treeRoot(digests(t, tc.Leaves)))
		})
	}
}

// digest decodes text, which must be the hex of one SHA-256 output.
func digest(t *testing.T, text string) [sha256.Size]byte {
	t.Helper()

	raw := unhex(t, text)
	require.Len(t, raw, sha256.Size)

	return [sha256.Size]byte(raw)
}

// digests decodes each of texts with digest.
func digests(t *testing.T, texts []string) [][sha256.Size]byte {
	t.Helper()

	var out [][sha256.Size]byte
	for _, text := range texts {
		out = append(out, digest(t, text))
	}

	return out
}

// label309 decodes into target the conformance file at name, a path under testdata/label-309.
func label309(t *testing.T, name string, target any) {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("testdata", "label-309", filepath.FromSlash(name)))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, target))
}

// unhex decodes text, which must be hex.
func unhex(t *testing.T, text string) []byte {
	t.Helper()

	raw, err := hex.DecodeString(text)
	require.NoError(t, err)

	return raw
}

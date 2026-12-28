package anchor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAppendHead(t *testing.T) {
	// The first byte grows at 24, 2^8, 2^16 and 2^32 (RFC 8949, section 3).
	tests := map[string]struct {
		value uint64
		want  string
	}{
		"largest in the first byte": {value: 23, want: "17"},
		"smallest with one byte":    {value: 24, want: "1818"},
		"largest with one byte":     {value: 0xff, want: "18ff"},
		"smallest with two bytes":   {value: 0x100, want: "190100"},
		"largest with two bytes":    {value: 0xffff, want: "19ffff"},
		"smallest with four bytes":  {value: 0x10000, want: "1a00010000"},
		"largest with four bytes":   {value: 0xffffffff, want: "1affffffff"},
		"smallest with eight bytes": {value: 0x100000000, want: "1b0000000100000000"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, hex.EncodeToString(appendHead(nil, majorUnsigned, tc.value)))
		})
	}
}

func TestAppendHead_Vectors(t *testing.T) {
	var file struct {
		Vectors []struct {
			ExpectedCBORHex string `json:"expected_cbor_hex"`
			InputJSON       string `json:"input_json"`
			Name            string `json:"name"`
		} `json:"vectors"`
	}
	label309(t, "cbor/canonical-encode-rfc8949-kat.json", &file)

	ran := 0
	for _, tc := range file.Vectors {
		if !strings.HasPrefix(tc.Name, "uint-") {
			continue
		}
		ran++

		t.Run(tc.Name, func(t *testing.T) {
			value, err := strconv.ParseUint(tc.InputJSON, 10, 64)
			require.NoError(t, err)
			require.Equal(t, tc.ExpectedCBORHex, hex.EncodeToString(appendHead(nil, majorUnsigned, value)))
		})
	}
	require.Positive(t, ran)
}

func TestChunkArray(t *testing.T) {
	body := func(length int) []byte { return bytes.Repeat([]byte{0xab}, length) }
	chunk := func(length int) string { return strings.Repeat("ab", length) }

	tests := map[string]struct {
		body []byte
		want string
	}{
		"one byte":            {body: body(1), want: "81" + "41" + chunk(1)},
		"one full chunk":      {body: body(64), want: "81" + "5840" + chunk(64)},
		"one byte over":       {body: body(65), want: "82" + "5840" + chunk(64) + "41" + chunk(1)},
		"two full chunks":     {body: body(128), want: "82" + "5840" + chunk(64) + "5840" + chunk(64)},
		"twenty-four chunks":  {body: body(24 * 64), want: "9818" + strings.Repeat("5840"+chunk(64), 24)},
		"a short final chunk": {body: body(64 + 23), want: "82" + "5840" + chunk(64) + "57" + chunk(23)},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, hex.EncodeToString(chunkArray(tc.body)))
		})
	}
}

func TestChunkArray_Vector(t *testing.T) {
	var file struct {
		Vectors []struct {
			ExpectedRecordBodyHex string `json:"expected_record_body_hex"`
			Label309ValueCBORHex  string `json:"label_309_value_cbor_hex"`
			Name                  string `json:"name"`
		} `json:"vectors"`
	}
	label309(t, "carriage/chunk-array-positive.json", &file)

	ran := 0
	for _, tc := range file.Vectors {
		// The other vectors split a body in ways a producer should not, and only a reader meets them.
		if tc.Name != "single-chunk-63-byte-body" {
			continue
		}
		ran++

		require.Equal(t, tc.Label309ValueCBORHex, hex.EncodeToString(chunkArray(unhex(t, tc.ExpectedRecordBodyHex))))
	}
	require.Equal(t, 1, ran)
}

func TestRecordBody(t *testing.T) {
	root := [sha256.Size]byte{}
	for i := range root {
		root[i] = byte(i)
	}

	// {"v": 1, "merkle": [{"alg": "rfc9162-sha256", "root": h'00..1f', "leaf_count": 1024}]}, keys in canonical order.
	want := "a2" +
		"6176" + "01" +
		"666d65726b6c65" + "81" + "a3" +
		"63616c67" + "6e726663393136322d736861323536" +
		"64726f6f74" + "5820" + hex.EncodeToString(root[:]) +
		"6a6c6561665f636f756e74" + "190400"
	require.Equal(t, want, hex.EncodeToString(recordBody(root, 1024)))
}

func TestRecordBody_Vector(t *testing.T) {
	var file struct {
		Vectors []struct {
			CBORHex string `json:"cbor_hex"`
			Name    string `json:"name"`
		} `json:"vectors"`
	}
	label309(t, "validator/validator-positive.json", &file)

	ran := 0
	for _, tc := range file.Vectors {
		if tc.Name != "merkle-leaf-count-max-valid" {
			continue
		}
		ran++

		root := [sha256.Size]byte(bytes.Repeat([]byte{0x77}, sha256.Size))
		require.Equal(t, tc.CBORHex, hex.EncodeToString(recordBody(root, 0xffffffff)))
	}
	require.Equal(t, 1, ran)
}

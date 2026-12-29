package anchor

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCborReader_Item_SimpleValues(t *testing.T) {
	cases := []struct {
		name       string
		encoded    []byte
		wellFormed bool
	}{
		{name: "false in one byte", encoded: []byte{0xf4}, wellFormed: true},
		{name: "null in one byte", encoded: []byte{0xf6}, wellFormed: true},
		{name: "simple value 32 in two bytes", encoded: []byte{0xf8, 0x20}, wellFormed: true},
		{name: "simple value 255 in two bytes", encoded: []byte{0xf8, 0xff}, wellFormed: true},
		{name: "simple value 0 in two bytes", encoded: []byte{0xf8, 0x00}},
		{name: "simple value 31 in two bytes", encoded: []byte{0xf8, 0x1f}},
		{name: "a two-byte simple value with its value missing", encoded: []byte{0xf8}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := cborReader{rest: tc.encoded}

			item, err := reader.item()

			if !tc.wellFormed {
				require.ErrorIs(t, err, errMalformed)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.encoded, item)
			require.Empty(t, reader.rest)
		})
	}
}

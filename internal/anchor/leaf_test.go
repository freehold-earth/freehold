package anchor

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/freehold-earth/freehold/internal/preimage"
	"github.com/freehold-earth/freehold/spec/schemas"
)

func TestPaddingLeaf(t *testing.T) {
	secret := [SecretSize]byte{1, 2, 3}

	// Position 258 is 0x00000102 as a 4-byte big-endian integer.
	mac := hmac.New(sha256.New, secret[:])
	mac.Write([]byte{0, 0, 1, 2})
	got := paddingLeaf(secret, 258)
	require.Equal(t, mac.Sum(nil), got[:])

	require.NotEqual(t, paddingLeaf(secret, 0), paddingLeaf(secret, 1))
	require.NotEqual(t, paddingLeaf(secret, 0), paddingLeaf([SecretSize]byte{}, 0))
}

func TestReceiptLeaf_Faults(t *testing.T) {
	_, err := receiptLeaf([SaltSize]byte{}, Signed{})
	require.ErrorIs(t, err, ErrSigned)

	_, err = receiptLeaf([SaltSize]byte{}, Signed{Receipt: []byte{1}})
	require.ErrorIs(t, err, ErrSigned)

	_, err = receiptLeaf([SaltSize]byte{}, Signed{Signature: []byte{1}})
	require.ErrorIs(t, err, ErrSigned)
}

func TestReceiptLeaf_SpecVector(t *testing.T) {
	var file struct {
		Vectors []struct {
			EncodingHex string `json:"encoding_hex"`
			Fields      []struct {
				Name     string `json:"name"`
				ValueHex string `json:"value_hex"`
			} `json:"fields"`
			Name string `json:"name"`
		} `json:"vectors"`
	}
	require.NoError(t, json.Unmarshal(schemas.EncodingVectors(), &file))

	ran := 0
	for _, tc := range file.Vectors {
		if tc.Name != "anchor-leaf-receipt-served" {
			continue
		}
		ran++

		raw := map[string][]byte{}
		for _, field := range tc.Fields {
			raw[field.Name] = unhex(t, field.ValueHex)
		}
		signed := Signed{Receipt: raw["receipt"], Signature: raw["signature"]}
		salt := [SaltSize]byte(raw["salt"])

		got, err := receiptLeaf(salt, signed)
		require.NoError(t, err)
		require.Equal(t, sha256.Sum256(unhex(t, tc.EncodingHex)), got)

		// A leaf depends on every field.
		other, err := receiptLeaf([SaltSize]byte{}, signed)
		require.NoError(t, err)
		require.NotEqual(t, got, other)

		// The two byte strings are length-prefixed, so moving a byte between them changes the leaf.
		moved := Signed{
			Receipt:   append(append([]byte{}, signed.Receipt...), signed.Signature[0]),
			Signature: signed.Signature[1:],
		}
		other, err = receiptLeaf(salt, moved)
		require.NoError(t, err)
		require.NotEqual(t, got, other)

		// The domain separator is the registered one.
		prefix, err := preimage.Encode(preimage.Text("spal/anchor-leaf/v1"))
		require.NoError(t, err)
		require.Equal(t, hex.EncodeToString(prefix), tc.EncodingHex[:2*len(prefix)])
	}
	require.Equal(t, 1, ran)
}

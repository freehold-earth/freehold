package anchor

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/freehold-earth/freehold/internal/preimage"
)

const (
	// SaltSize is the length in bytes of the salt of a receipt's leaf.
	SaltSize = 32

	// SecretSize is the length in bytes of a batch secret.
	SecretSize = 32

	// leafDomainSeparator is the first field of the bytes a receipt's leaf is the hash of.
	leafDomainSeparator = "spal/anchor-leaf/v1"
)

// Signed is a terms receipt as an anchor covers it.
type Signed struct {
	// Receipt is the canonical bytes of the receipt, which its signature covers.
	Receipt []byte

	// Signature is the receipt's signature, as raw bytes.
	Signature []byte
}

// paddingLeaf returns the leaf at position of a batch that holds no receipt there.
func paddingLeaf(secret [SecretSize]byte, position uint32) [sha256.Size]byte {
	mac := hmac.New(sha256.New, secret[:])
	mac.Write(binary.BigEndian.AppendUint32(nil, position))

	return [sha256.Size]byte(mac.Sum(nil))
}

// receiptLeaf returns the leaf that stands for signed under salt.
// It returns ErrSigned when signed has no receipt bytes or no signature.
func receiptLeaf(salt [SaltSize]byte, signed Signed) ([sha256.Size]byte, error) {
	if len(signed.Receipt) == 0 || len(signed.Signature) == 0 {
		return [sha256.Size]byte{}, ErrSigned
	}

	// The field order is fixed by spec/protocols/preimage-encoding.md.
	encoded, err := preimage.Encode(
		preimage.Text(leafDomainSeparator),
		preimage.Fixed(salt[:], SaltSize),
		preimage.Variable(signed.Receipt),
		preimage.Variable(signed.Signature),
	)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: %w", ErrSigned, err)
	}

	return sha256.Sum256(encoded), nil
}

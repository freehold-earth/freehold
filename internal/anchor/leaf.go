package anchor

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/freehold-earth/freehold/internal/preimage"
	"github.com/freehold-earth/freehold/internal/receipt"
)

const (
	// leafDomainSeparator is the first field of the bytes a receipt's leaf is the hash of.
	leafDomainSeparator = "spal/anchor-leaf/v1"

	// nameDomainSeparator is the first field of the bytes a receipt's name is the hash of.
	nameDomainSeparator = "spal/anchor-receipt/v1"

	// saltSize is the length in bytes of the salt of a receipt's leaf.
	saltSize = 32

	// secretSize is the length in bytes of a batch secret.
	secretSize = 32
)

// Signed is a terms receipt as an anchor covers it.
type Signed struct {
	// Receipt is the canonical bytes of the receipt, which its signature covers.
	Receipt []byte

	// Signature is the receipt's signature, as raw bytes.
	Signature []byte
}

// FromReceipt returns r as an anchor covers it.
// It returns ErrSigned when r is not a valid receipt.
// NOTE: FromReceipt does not verify the signature.
func FromReceipt(r receipt.Receipt) (Signed, error) {
	message, signature, err := r.Signed()
	if err != nil {
		return Signed{}, fmt.Errorf("%w: %w", ErrSigned, err)
	}

	return Signed{Receipt: message, Signature: signature}, nil
}

// Name returns the name of the receipt, which a batch finds the receipt's leaf by.
// Two receipts have one name only when they are the same receipt.
// It returns ErrSigned when s has no receipt bytes or no signature.
// NOTE: A name has no salt, so a guessed receipt can be tested against it, and it must not be published.
func (s Signed) Name() ([sha256.Size]byte, error) {
	if len(s.Receipt) == 0 || len(s.Signature) == 0 {
		return [sha256.Size]byte{}, ErrSigned
	}

	// The field order is fixed by spec/protocols/preimage-encoding.md.
	encoded, err := preimage.Encode(
		preimage.Text(nameDomainSeparator),
		preimage.Variable(s.Receipt),
		preimage.Variable(s.Signature),
	)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: %w", ErrSigned, err)
	}

	return sha256.Sum256(encoded), nil
}

// paddingLeaf returns the leaf at position of a batch that holds no receipt there.
func paddingLeaf(secret [secretSize]byte, position uint32) [sha256.Size]byte {
	mac := hmac.New(sha256.New, secret[:])
	mac.Write(binary.BigEndian.AppendUint32(nil, position))

	return [sha256.Size]byte(mac.Sum(nil))
}

// receiptLeaf returns the leaf that stands for signed under salt.
// It returns ErrSigned when signed has no receipt bytes or no signature.
func receiptLeaf(salt [saltSize]byte, signed Signed) ([sha256.Size]byte, error) {
	if len(signed.Receipt) == 0 || len(signed.Signature) == 0 {
		return [sha256.Size]byte{}, ErrSigned
	}

	// The field order is fixed by spec/protocols/preimage-encoding.md.
	encoded, err := preimage.Encode(
		preimage.Text(leafDomainSeparator),
		preimage.Fixed(salt[:], saltSize),
		preimage.Variable(signed.Receipt),
		preimage.Variable(signed.Signature),
	)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: %w", ErrSigned, err)
	}

	return sha256.Sum256(encoded), nil
}

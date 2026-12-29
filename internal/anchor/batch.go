package anchor

import (
	"crypto/sha256"
	"fmt"
	"io"
	"math/bits"
	"math/rand/v2"
)

const (
	// MetadataLabel is the transaction metadata label that an anchor's record is carried under.
	MetadataLabel = 309

	// maxLeaves is the most leaves a batch holds: the largest power of two that a record's leaf count can state.
	maxLeaves = 1 << 31

	// minLeaves is the fewest leaves a batch holds, so that a small batch does not show its size.
	minLeaves = 1024

	// seedSize is the length in bytes of the seed that fixes the order of a batch.
	seedSize = 32
)

// Batch is the ordered list of leaves that one anchor commits to.
// A Batch is made by NewBatch and does not change.
type Batch struct {
	// leaves is the ordered list, receipts and padding.
	leaves [][sha256.Size]byte

	// placed says where each receipt is, in the order the receipts were given.
	placed []placement

	// root is the root of the tree over leaves.
	root [sha256.Size]byte

	// secret is the batch secret, which every padding leaf is derived from.
	secret [SecretSize]byte
}

// placement is where one receipt's leaf is in a batch, and the salt it was made with.
type placement struct {
	position uint32
	salt     [SaltSize]byte
}

// NewBatch returns a batch that holds receipts and padding in a random order.
// The batch has at least 1,024 leaves, and otherwise the smallest power of two that holds every receipt.
// It draws the batch secret, the order and each receipt's salt from random.
// It returns ErrSigned when a receipt has no signed bytes or no signature, ErrTooMany for more receipts than
// one batch holds, and ErrRandom when random fails or runs out.
// NOTE: random must be a cryptographic source, because the salts and the order hide the other receipts from the
// holder of a proof.
func NewBatch(random io.Reader, receipts []Signed) (*Batch, error) {
	size, ok := leafCount(len(receipts))
	if !ok {
		return nil, fmt.Errorf("%w: %d receipts, above the maximum of %d", ErrTooMany, len(receipts), maxLeaves)
	}

	batch := &Batch{
		leaves: make([][sha256.Size]byte, size),
		placed: make([]placement, len(receipts)),
	}
	var seed [seedSize]byte
	if err := draw(random, batch.secret[:], seed[:]); err != nil {
		return nil, err
	}

	// A position below maxLeaves fits in 32 bits.
	for position := range batch.leaves {
		batch.leaves[position] = paddingLeaf(batch.secret, uint32(position))
	}

	// The first positions of a random order of all positions are a uniform choice of distinct positions.
	order := rand.New(rand.NewChaCha8(seed)).Perm(size)
	for i, signed := range receipts {
		placed := &batch.placed[i]
		placed.position = uint32(order[i])
		if err := draw(random, placed.salt[:]); err != nil {
			return nil, err
		}

		leaf, err := receiptLeaf(placed.salt, signed)
		if err != nil {
			return nil, err
		}
		batch.leaves[placed.position] = leaf
	}
	batch.root = treeRoot(batch.leaves)

	return batch, nil
}

// Metadatum returns the CBOR value that the anchor's transaction carries under MetadataLabel.
func (b *Batch) Metadatum() []byte {
	return chunkArray(b.Record())
}

// Record returns the canonical bytes of the batch's CIP-0190 record.
func (b *Batch) Record() []byte {
	// The conversion cannot overflow because a batch holds at most maxLeaves leaves.
	return recordBody(b.root, uint32(len(b.leaves)))
}

// Root returns the root of the tree over the batch's leaves.
func (b *Batch) Root() [sha256.Size]byte {
	return b.root
}

// Size returns the number of leaves in the batch, receipts and padding together.
func (b *Batch) Size() int {
	return len(b.leaves)
}

// draw fills each of targets from random, in order.
func draw(random io.Reader, targets ...[]byte) error {
	for _, target := range targets {
		if _, err := io.ReadFull(random, target); err != nil {
			return fmt.Errorf("%w: %w", ErrRandom, err)
		}
	}

	return nil
}

// leafCount returns the number of leaves in a batch of receipts receipts.
// It reports false when a batch cannot hold that many.
func leafCount(receipts int) (int, bool) {
	if receipts > maxLeaves {
		return 0, false
	}
	if receipts <= minLeaves {
		return minLeaves, true
	}

	// The smallest power of two that is at least receipts.
	return 1 << bits.Len(uint(receipts-1)), true
}

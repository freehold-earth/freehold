package anchor

import (
	"bytes"
	"crypto/sha256"
	"io"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/require"
)

// randomStream returns a source of random bytes that is the same for the same seed.
func randomStream(t *testing.T, seed byte) io.Reader {
	t.Helper()

	return rand.NewChaCha8([32]byte{seed})
}

// nameOf returns the name of signed.
func nameOf(t *testing.T, signed Signed) [sha256.Size]byte {
	t.Helper()

	name, err := signed.Name()
	require.NoError(t, err)

	return name
}

// signedReceipts returns count receipts that differ from one another.
func signedReceipts(t *testing.T, count int) []Signed {
	t.Helper()

	receipts := make([]Signed, 0, count)
	for i := range count {
		receipts = append(receipts, Signed{
			Receipt:   []byte{'r', byte(i >> 8), byte(i)},
			Signature: []byte{'s', byte(i >> 8), byte(i)},
		})
	}

	return receipts
}

func TestLeafCount(t *testing.T) {
	tests := map[string]struct {
		receipts int
		want     int
		wantOK   bool
	}{
		"no receipts":                {receipts: 0, want: 1024, wantOK: true},
		"one receipt":                {receipts: 1, want: 1024, wantOK: true},
		"exactly the minimum":        {receipts: 1024, want: 1024, wantOK: true},
		"one above the minimum":      {receipts: 1025, want: 2048, wantOK: true},
		"a power of two":             {receipts: 4096, want: 4096, wantOK: true},
		"one above a power of two":   {receipts: 4097, want: 8192, wantOK: true},
		"the largest batch":          {receipts: 1 << 31, want: 1 << 31, wantOK: true},
		"one above the largest":      {receipts: 1<<31 + 1, wantOK: false},
		"far above the largest":      {receipts: 1 << 40, wantOK: false},
		"one below the largest":      {receipts: 1<<31 - 1, want: 1 << 31, wantOK: true},
		"just below a power of two":  {receipts: 2047, want: 2048, wantOK: true},
		"a count that is not a size": {receipts: 3000, want: 4096, wantOK: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, ok := leafCount(tc.receipts)
			require.Equal(t, tc.wantOK, ok)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestNewBatch(t *testing.T) {
	tests := map[string]struct {
		receipts int
		wantSize int
	}{
		"no receipts":           {receipts: 0, wantSize: 1024},
		"a few receipts":        {receipts: 16, wantSize: 1024},
		"a full minimum batch":  {receipts: 1024, wantSize: 1024},
		"one above the minimum": {receipts: 1025, wantSize: 2048},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			receipts := signedReceipts(t, tc.receipts)
			batch, err := NewBatch(randomStream(t, 1), receipts)
			require.NoError(t, err)
			require.Equal(t, tc.wantSize, len(batch.leaves))
			require.Len(t, batch.leaves, tc.wantSize)
			require.Len(t, batch.placed, tc.receipts)

			// Each receipt's leaf is at its own position, under its own salt.
			held := map[uint32]bool{}
			salts := map[[saltSize]byte]bool{}
			for i, placed := range batch.placed {
				want, err := receiptLeaf(placed.salt, receipts[i])
				require.NoError(t, err)
				require.Equal(t, want, batch.leaves[placed.position])

				held[placed.position] = true
				salts[placed.salt] = true
			}
			require.Len(t, held, tc.receipts)
			require.Len(t, salts, tc.receipts)

			// Every other position holds the padding leaf of that position.
			for position, leaf := range batch.leaves {
				if !held[uint32(position)] {
					require.Equal(t, paddingLeaf(batch.secret, uint32(position)), leaf)
				}
			}

			require.Equal(t, treeRoot(batch.leaves), batch.root)
			require.Equal(t, recordBody(batch.root, uint32(tc.wantSize)), batch.Record())
			require.Equal(t, chunkArray(batch.Record()), batch.Metadatum())
		})
	}
}

func TestNewBatch_ReceiptGivenTwice(t *testing.T) {
	receipts := signedReceipts(t, 3)
	twice := append(append([]Signed{}, receipts...), receipts[0], receipts[2])

	batch, err := NewBatch(randomStream(t, 1), twice)
	require.NoError(t, err)
	require.Equal(t, len(receipts), batch.Len())
	once, err := NewBatch(randomStream(t, 1), receipts)
	require.NoError(t, err)

	// The receipt has one leaf, so the batch is the one its distinct receipts give.
	require.Equal(t, once, batch)
	require.Len(t, batch.placed, 3)
}

func TestNewBatch_Faults(t *testing.T) {
	t.Run("a receipt with no signature", func(t *testing.T) {
		receipts := signedReceipts(t, 3)
		receipts[1].Signature = nil

		batch, err := NewBatch(randomStream(t, 1), receipts)
		require.ErrorIs(t, err, ErrSigned)
		require.Nil(t, batch)
	})

	t.Run("a random source that runs out", func(t *testing.T) {
		// The secret and the order take 64 bytes, and each salt 32 more.
		for _, available := range []int{0, 31, 63, 64, 95} {
			batch, err := NewBatch(io.LimitReader(randomStream(t, 1), int64(available)), signedReceipts(t, 1))
			require.ErrorIs(t, err, ErrRandom, "with %d bytes", available)
			require.Nil(t, batch)
		}

		_, err := NewBatch(io.LimitReader(randomStream(t, 1), 96), signedReceipts(t, 1))
		require.NoError(t, err)
	})
}

func TestNewBatch_Order(t *testing.T) {
	receipts := signedReceipts(t, 64)

	positions := func(seed byte) []uint32 {
		batch, err := NewBatch(randomStream(t, seed), receipts)
		require.NoError(t, err)

		out := make([]uint32, 0, len(batch.placed))
		for _, placed := range batch.placed {
			out = append(out, placed.position)
		}

		return out
	}

	first := positions(1)
	require.Equal(t, first, positions(1))
	require.NotEqual(t, first, positions(2))

	// Receipts kept in the order given, at the front, would show a holder of a proof how many there are.
	inFront := 0
	for _, position := range first {
		if position < uint32(len(receipts)) {
			inFront++
		}
	}
	require.Less(t, inFront, len(receipts)/2)
}

func TestNewBatch_SameStreamSameBatch(t *testing.T) {
	receipts := signedReceipts(t, 5)

	first, err := NewBatch(randomStream(t, 7), receipts)
	require.NoError(t, err)
	second, err := NewBatch(randomStream(t, 7), receipts)
	require.NoError(t, err)
	other, err := NewBatch(randomStream(t, 8), receipts)
	require.NoError(t, err)

	require.Equal(t, first.root, second.root)
	require.NotEqual(t, first.root, other.root)
	require.NotEqual(t, [sha256.Size]byte{}, first.root)
	require.False(t, bytes.Equal(first.Record(), other.Record()))
}

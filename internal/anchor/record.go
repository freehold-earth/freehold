package anchor

import (
	"crypto/sha256"
	"slices"
)

const (
	// chunkSize is the longest byte string that the Cardano ledger accepts in transaction metadata.
	chunkSize = 64

	// recordVersion is the version of the CIP-0190 record.
	recordVersion = 1

	// treeAlgorithm is the CIP-0190 name of the tree: the Merkle tree of RFC 9162 with SHA-256.
	treeAlgorithm = "rfc9162-sha256"
)

// chunkArray returns the value that a transaction carries under the metadata label for body, the bytes of a record.
// The value is a CBOR array of byte strings that give body when joined, each of chunkSize bytes except the last.
func chunkArray(body []byte) []byte {
	count := (len(body) + chunkSize - 1) / chunkSize
	out := appendHead(nil, majorArray, uint64(count))
	for chunk := range slices.Chunk(body, chunkSize) {
		out = appendBytes(out, chunk)
	}

	return out
}

// recordBody returns the canonical bytes of the record that commits to root over size leaves and to nothing else.
// Canonical CBOR sorts the keys of a map by their encoded bytes, which puts a shorter key first.
func recordBody(root [sha256.Size]byte, size uint32) []byte {
	out := appendHead(nil, majorMap, 2)

	out = appendText(out, "v")
	out = appendHead(out, majorUnsigned, recordVersion)

	out = appendText(out, "merkle")
	out = appendHead(out, majorArray, 1)
	out = appendHead(out, majorMap, 3)

	out = appendText(out, "alg")
	out = appendText(out, treeAlgorithm)

	out = appendText(out, "root")
	out = appendBytes(out, root[:])

	out = appendText(out, "leaf_count")
	out = appendHead(out, majorUnsigned, uint64(size))

	return out
}

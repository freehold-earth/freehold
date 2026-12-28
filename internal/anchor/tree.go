package anchor

import "crypto/sha256"

const (
	// leafPrefix begins the input of a leaf's hash, so that no leaf hashes as a node.
	leafPrefix = 0x00

	// nodePrefix begins the input of an inner node's hash.
	nodePrefix = 0x01
)

// leafHash returns the tree's hash of one leaf.
func leafHash(leaf [sha256.Size]byte) [sha256.Size]byte {
	return sha256.Sum256(append([]byte{leafPrefix}, leaf[:]...))
}

// nodeHash returns the tree's hash of the node above left and right.
func nodeHash(left [sha256.Size]byte, right [sha256.Size]byte) [sha256.Size]byte {
	input := make([]byte, 0, 1+2*sha256.Size)
	input = append(input, nodePrefix)
	input = append(input, left[:]...)
	input = append(input, right[:]...)

	return sha256.Sum256(input)
}

// rootFromPath returns the root of the tree of size leaves that holds leaf at index, given the leaf's path.
// It reports false when no tree of that size has such a path.
// The steps are those of RFC 9162, section 2.1.3.2.
func rootFromPath(
	leaf [sha256.Size]byte,
	index uint64,
	size uint64,
	path [][sha256.Size]byte,
) ([sha256.Size]byte, bool) {
	if index >= size {
		return [sha256.Size]byte{}, false
	}

	node, last := index, size-1
	hash := leafHash(leaf)
	for _, sibling := range path {
		if last == 0 {
			return [sha256.Size]byte{}, false
		}
		if node&1 == 1 || node == last {
			hash = nodeHash(sibling, hash)
			// A node with no right sibling moves up unchanged until it has a left one.
			for node&1 == 0 && node != 0 {
				node >>= 1
				last >>= 1
			}
		} else {
			hash = nodeHash(hash, sibling)
		}
		node >>= 1
		last >>= 1
	}

	return hash, last == 0
}

// split returns the size of the left subtree of a tree of size leaves: the largest power of two below size.
// NOTE: size must be at least 2.
func split(size int) int {
	k := 1
	for k<<1 < size {
		k <<= 1
	}

	return k
}

// treePath returns the path of the leaf at index: the hashes that give the root when combined with the leaf in turn.
// NOTE: index must be a position in leaves.
func treePath(leaves [][sha256.Size]byte, index int) [][sha256.Size]byte {
	if len(leaves) == 1 {
		return nil
	}

	k := split(len(leaves))
	if index < k {
		return append(treePath(leaves[:k], index), treeRoot(leaves[k:]))
	}

	return append(treePath(leaves[k:], index-k), treeRoot(leaves[:k]))
}

// treeRoot returns the root of the rfc9162-sha256 tree over leaves.
// NOTE: leaves must not be empty.
func treeRoot(leaves [][sha256.Size]byte) [sha256.Size]byte {
	if len(leaves) == 1 {
		return leafHash(leaves[0])
	}

	k := split(len(leaves))

	return nodeHash(treeRoot(leaves[:k]), treeRoot(leaves[k:]))
}

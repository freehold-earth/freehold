package anchor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/freehold-earth/freehold/internal/audit"
)

const (
	// leavesFile is the name of the file that holds a saved batch's list of leaves.
	leavesFile = "leaves.cbor"

	// leavesFormat names the CIP-0190 leaves-list document.
	leavesFormat = "cardano-poe-merkle-leaves-v1"

	// leavesKey is the key of the leaves in a leaves-list document.
	leavesKey = "leaves"

	// ownerOnly is the permission of a saved file, which only its owner may read and write.
	ownerOnly fs.FileMode = 0o600

	// privateFile is the name of the file that holds what an operator keeps to itself about a saved batch.
	privateFile = "batch.json"

	// savedVersion is the version of the form of privateFile.
	savedVersion = 1

	// stagingPattern names the directory a batch is written in before it is moved into place.
	stagingPattern = ".batch-*"
)

// savedBatch is the content of privateFile.
type savedBatch struct {
	Version   int            `json:"version"`
	Root      string         `json:"root"`
	LeafCount int            `json:"leaf_count"`
	Secret    string         `json:"secret"`
	ReadTo    audit.Position `json:"read_to"`
	Receipts  []savedReceipt `json:"receipts"`
}

// savedReceipt is where one receipt's leaf is in a saved batch, and the salt it was made with.
type savedReceipt struct {
	Name     string `json:"name"`
	Position uint32 `json:"position"`
	Salt     string `json:"salt"`
}

// Load returns the batch saved in the directory dir, and the place its receipts were read up to.
// It returns ErrSaved when the directory does not hold what Save writes: each file must be in the exact form Save
// gives it, the list of leaves must give the stated root, and every leaf that is not a receipt's must be the padding
// that the batch secret gives.
// NOTE: Load cannot check the place and the salt of a receipt, because a saved batch does not hold the receipts.
func Load(dir string) (*Batch, audit.Position, error) {
	document, err := os.ReadFile(filepath.Join(dir, leavesFile))
	if err != nil {
		return nil, audit.Position{}, fmt.Errorf("reading a saved batch: %w", err)
	}
	private, err := os.ReadFile(filepath.Join(dir, privateFile))
	if err != nil {
		return nil, audit.Position{}, fmt.Errorf("reading a saved batch: %w", err)
	}

	leaves, err := readLeavesList(document)
	if err != nil {
		return nil, audit.Position{}, fmt.Errorf("%w: %w", ErrSaved, err)
	}
	var saved savedBatch
	// The file holds the batch secret and the decoder's error can quote the file, so the cause is not returned.
	if json.Unmarshal(private, &saved) != nil {
		return nil, audit.Position{}, fmt.Errorf("%w: the operator's file is not well-formed", ErrSaved)
	}
	batch, err := saved.batch(leaves)
	if err != nil {
		return nil, audit.Position{}, fmt.Errorf("%w: %w", ErrSaved, err)
	}
	// The file has one form, so equal bytes mean it holds what was read from it and nothing else.
	if written, err := batch.saved(saved.ReadTo).encode(); err != nil || !bytes.Equal(private, written) {
		return nil, audit.Position{}, fmt.Errorf(
			"%w: the operator's file is not in the form it is written in",
			ErrSaved,
		)
	}

	return batch, saved.ReadTo, nil
}

// Save writes the batch to a new directory dir, with readTo as the place its receipts were read up to.
// The directory holds the list of leaves as a CIP-0190 leaves-list document, which can be given to an auditor,
// and a file of what the operator keeps to itself: the batch secret, and the place and salt of each receipt.
// The directory appears whole or not at all, and only its owner can read it.
// After an error the directory is not there, unless it could not be removed, which the error then says.
// It returns an error that wraps fs.ErrExist when dir exists.
func (b *Batch) Save(dir string, readTo audit.Position) (err error) {
	if !readTo.Valid() {
		return errors.New("saving a batch: the receipts were read up to no place in an audit record")
	}
	// A trailing separator would make the directory its own parent.
	dir = filepath.Clean(dir)
	private, err := b.saved(readTo).encode()
	if err != nil {
		return fmt.Errorf("saving a batch: %w", err)
	}

	_, err = os.Lstat(dir)
	if err == nil {
		return fmt.Errorf("saving a batch: %w", fs.ErrExist)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("saving a batch: %w", err)
	}
	// Only the owner can enter a directory that MkdirTemp makes.
	staging, err := os.MkdirTemp(filepath.Dir(dir), stagingPattern)
	if err != nil {
		return fmt.Errorf("saving a batch: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(staging))
		}
	}()

	if err := writeSynced(filepath.Join(staging, leavesFile), leavesList(b.leaves)); err != nil {
		return fmt.Errorf("saving a batch: %w", err)
	}
	if err := writeSynced(filepath.Join(staging, privateFile), private); err != nil {
		return fmt.Errorf("saving a batch: %w", err)
	}
	if err := syncDir(staging); err != nil {
		return fmt.Errorf("saving a batch: %w", err)
	}
	if err := os.Rename(staging, dir); err != nil {
		return fmt.Errorf("saving a batch: %w", err)
	}
	// The new name is on disk once the directory that holds it is.
	// Until then a crash can undo the move, so the batch is taken away and not reported as saved.
	if err := syncDir(filepath.Dir(dir)); err != nil {
		return fmt.Errorf("saving a batch: %w", errors.Join(err, os.RemoveAll(dir)))
	}

	return nil
}

// batch returns the batch that s and leaves describe together.
// It returns an error when they do not belong together: every leaf must be a receipt's leaf that s places, or the
// padding leaf that the secret gives for its position.
func (s savedBatch) batch(leaves [][sha256.Size]byte) (*Batch, error) {
	batch := &Batch{
		index:  make(map[[sha256.Size]byte]int, len(s.Receipts)),
		leaves: leaves,
		placed: make([]placement, len(s.Receipts)),
		root:   treeRoot(leaves),
	}
	var root [sha256.Size]byte
	rootRead := decodeFixed(s.Root, root[:])
	secretRead := decodeFixed(s.Secret, batch.secret[:])
	size, ok := leafCount(len(s.Receipts))
	switch {
	case s.Version != savedVersion:
		return nil, fmt.Errorf("not version %d of the operator's file", savedVersion)
	case !rootRead || root != batch.root || s.LeafCount != len(leaves):
		return nil, errors.New("the operator's file is for another list of leaves")
	case !ok || size != len(leaves):
		return nil, errors.New("not the number of leaves a batch of these receipts has")
	case !secretRead:
		return nil, fmt.Errorf("the batch secret is not the hex of %d bytes", secretSize)
	case !s.ReadTo.Valid():
		return nil, errors.New("the receipts were read up to no place in an audit record")
	}

	held := make(map[uint32]bool, len(s.Receipts))
	for i, receipt := range s.Receipts {
		placed := &batch.placed[i]
		nameRead := decodeFixed(receipt.Name, placed.name[:])
		_, named := batch.index[placed.name]
		saltRead := decodeFixed(receipt.Salt, placed.salt[:])
		// A name that was read is hex, so it is safe to state.
		switch {
		case !nameRead:
			return nil, fmt.Errorf("the name of a receipt is not the hex of %d bytes", sha256.Size)
		case named:
			return nil, fmt.Errorf("two receipts have the name %s", receipt.Name)
		case int64(receipt.Position) >= int64(len(leaves)) || held[receipt.Position]:
			return nil, fmt.Errorf("the receipt %s is at no place of its own in the batch", receipt.Name)
		case !saltRead:
			return nil, fmt.Errorf("the salt of the receipt %s is not the hex of %d bytes", receipt.Name, saltSize)
		}
		batch.index[placed.name] = i
		held[receipt.Position] = true
		placed.position = receipt.Position
	}
	// A position below maxLeaves fits in 32 bits.
	for position, leaf := range leaves {
		if !held[uint32(position)] && leaf != paddingLeaf(batch.secret, uint32(position)) {
			return nil, errors.New("a leaf is neither a receipt's nor the padding its position has")
		}
	}

	return batch, nil
}

// decodeFixed fills target from text, and reports whether text is the hex of exactly that many bytes.
func decodeFixed(text string, target []byte) bool {
	decoded, err := hex.DecodeString(text)
	if err != nil || len(decoded) != len(target) {
		return false
	}
	copy(target, decoded)

	return true
}

// encode returns the content of privateFile for s, which has one form.
func (s savedBatch) encode() ([]byte, error) {
	encoded, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}

	return append(encoded, '\n'), nil
}

// leavesList returns the CIP-0190 leaves-list document for leaves, in its one canonical form.
// Canonical CBOR sorts the keys of a map by their encoded bytes, which puts a shorter key first.
func leavesList(leaves [][sha256.Size]byte) []byte {
	root := treeRoot(leaves)
	out := appendHead(nil, majorMap, 5)

	out = appendText(out, "root")
	out = appendBytes(out, root[:])

	out = appendText(out, "format")
	out = appendText(out, leavesFormat)

	out = appendText(out, leavesKey)
	out = appendHead(out, majorArray, uint64(len(leaves)))
	for _, leaf := range leaves {
		out = appendBytes(out, leaf[:])
	}

	out = appendText(out, "tree_alg")
	out = appendText(out, treeAlgorithm)

	out = appendText(out, "leaf_count")
	out = appendHead(out, majorUnsigned, uint64(len(leaves)))

	return out
}

// readLeavesList returns the leaves of document, a leaves-list document in the form leavesList writes.
// NOTE: It refuses a document with the optional note on how its leaves were made, which leavesList does not write.
func readLeavesList(document []byte) ([][sha256.Size]byte, error) {
	reader := cborReader{rest: document}
	head, err := reader.head()
	if err != nil {
		return nil, err
	}
	if head.major != majorMap || head.indefinite {
		return nil, fmt.Errorf("%w: a list of leaves that is not a map with a stated length", errMalformed)
	}

	var leaves [][sha256.Size]byte
	for range head.value {
		key, err := reader.head()
		if err != nil {
			return nil, err
		}
		if key.major != majorText || key.indefinite {
			return nil, fmt.Errorf("%w: a key that is not text with a stated length", errMalformed)
		}
		name, err := reader.take(key.value)
		if err != nil {
			return nil, err
		}
		if string(name) != leavesKey {
			if err := reader.skip(1); err != nil {
				return nil, err
			}
			continue
		}

		list, err := reader.head()
		if err != nil {
			return nil, err
		}
		// Each leaf takes more than one byte, so a count above the bytes left is false.
		if list.major != majorArray || list.indefinite || leaves != nil || list.value > uint64(len(reader.rest)) {
			return nil, fmt.Errorf("%w: leaves that are not one array with a stated length", errMalformed)
		}
		leaves = make([][sha256.Size]byte, 0, list.value)
		for range list.value {
			leaf, err := reader.byteString()
			if err != nil {
				return nil, err
			}
			if len(leaf) != sha256.Size {
				return nil, fmt.Errorf("%w: a leaf that is not %d bytes", errMalformed, sha256.Size)
			}
			leaves = append(leaves, [sha256.Size]byte(leaf))
		}
	}
	// A document has one canonical form, so equal bytes mean the same root, count, format and tree and nothing else.
	if len(leaves) == 0 || !bytes.Equal(document, leavesList(leaves)) {
		return nil, fmt.Errorf("%w: not the canonical list of its leaves", errMalformed)
	}

	return leaves, nil
}

// saved returns the content of privateFile for the batch, with readTo as the place its receipts were read up to.
func (b *Batch) saved(readTo audit.Position) savedBatch {
	saved := savedBatch{
		Version:   savedVersion,
		Root:      hex.EncodeToString(b.root[:]),
		LeafCount: len(b.leaves),
		Secret:    hex.EncodeToString(b.secret[:]),
		ReadTo:    readTo,
		Receipts:  make([]savedReceipt, 0, len(b.placed)),
	}
	for _, placed := range b.placed {
		saved.Receipts = append(saved.Receipts, savedReceipt{
			Name:     hex.EncodeToString(placed.name[:]),
			Position: placed.position,
			Salt:     hex.EncodeToString(placed.salt[:]),
		})
	}

	return saved
}

// syncDir writes the entries of the directory dir to disk.
func syncDir(dir string) error {
	opened, err := os.Open(dir)
	if err != nil {
		return err
	}

	return errors.Join(opened.Sync(), opened.Close())
}

// writeSynced writes content to a new file at path that only its owner can read, and returns once it is on disk.
func writeSynced(path string, content []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, ownerOnly)
	if err != nil {
		return err
	}
	if _, err := file.Write(content); err != nil {
		return errors.Join(err, file.Close())
	}

	return errors.Join(file.Sync(), file.Close())
}

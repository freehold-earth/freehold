package anchor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"math"
	"time"
)

const (
	// certificateChain is the chain that a certificate names.
	certificateChain = "cardano"

	// certificateClaim is the claim a certificate makes in words, as its specification gives it.
	certificateClaim = "Each listed hash was included in a Merkle tree whose root was published on the Cardano " +
		"blockchain in the referenced transaction under metadata label 309; therefore each hash provably existed " +
		"on or before the stated block time."

	// certificateFormat names the JSON form of an inclusion certificate.
	certificateFormat = "label-309-inclusion-certificate-v1"

	// certificateMethod says in words how a certificate is checked, as its specification gives it.
	certificateMethod = "RFC 9162 (Certificate Transparency) SHA-256 inclusion proof. For each item, recompute the " +
		"Merkle root from leaf+index+tree_size+proof and compare to merkle.root; then confirm merkle.root equals " +
		"the merkle[].root in the Label 309 record of anchor.tx_hash on any public Cardano explorer."

	// certificateTimeAuthority names who asserts a certificate's time, as its specification gives it.
	certificateTimeAuthority = "Cardano blockchain (block time), via public explorers"

	// certificateTimeLayout is how a certificate writes its block time as text.
	certificateTimeLayout = "2006-01-02T15:04:05.000Z"

	// maxBlockTime is the first second that a certificate cannot state: the start of the year 10000.
	maxBlockTime = 253402300800

	// maxPathLength is the longest path of any leaf, in a tree of the most leaves a record can state.
	maxPathLength = 32

	// proofVersion is the version of the proof format.
	proofVersion = 1
)

// Claim is what a checked proof says about the chain.
type Claim struct {
	// BlockHash is the hash of the block that holds the anchor's transaction.
	BlockHash [sha256.Size]byte

	// BlockHeight is the height of that block.
	BlockHeight uint64

	// Network is the Cardano network the block is on, such as mainnet or preprod.
	Network string

	// Slot is the slot of that block.
	Slot uint64

	// TransactionID is the ID of the anchor's transaction.
	TransactionID [sha256.Size]byte
}

// Inclusion is where an anchor's transaction is on chain.
type Inclusion struct {
	// BlockHash is the hash of the block that holds the transaction.
	BlockHash [sha256.Size]byte

	// BlockHeight is the height of that block.
	BlockHeight uint64

	// BlockTime is the time of that block.
	BlockTime time.Time

	// Network is the Cardano network the block is on, such as mainnet or preprod.
	Network string

	// Slot is the slot of that block.
	Slot uint64

	// Transaction is the whole transaction, as the bytes the network accepted.
	Transaction []byte
}

// certificate is an inclusion certificate in its JSON form, with the members a proof uses.
type certificate struct {
	Format       string                  `json:"format"`
	Anchor       certificateAnchor       `json:"anchor"`
	Merkle       certificateMerkle       `json:"merkle"`
	Items        []certificateItem       `json:"items"`
	Claim        string                  `json:"claim"`
	Verification certificateVerification `json:"verification"`
}

// certificateAnchor names the transaction that carries a certificate's root.
type certificateAnchor struct {
	Chain         string  `json:"chain"`
	Network       string  `json:"network"`
	TxHash        string  `json:"tx_hash"`
	MetadataLabel uint64  `json:"metadata_label"`
	BlockTime     int64   `json:"block_time"`
	BlockTimeISO  string  `json:"block_time_iso"`
	BlockHeight   *uint64 `json:"block_height"`
	Slot          *uint64 `json:"slot"`
}

// certificateItem is one leaf of a certificate and its path.
type certificateItem struct {
	Leaf     string   `json:"leaf"`
	Index    uint64   `json:"index"`
	Proof    []string `json:"proof"`
	Verified bool     `json:"verified"`
}

// certificateMerkle is the tree that a certificate's items are under.
type certificateMerkle struct {
	TreeAlg  string `json:"tree_alg"`
	Root     string `json:"root"`
	TreeSize uint64 `json:"tree_size"`
}

// certificateVerification is a certificate's own account of how it is checked.
type certificateVerification struct {
	Method              string `json:"method"`
	RequiresIssuerTrust bool   `json:"requires_issuer_trust"`
	TimeAssertedBy      string `json:"time_asserted_by"`
}

// hexReader decodes the hex members of a proof and keeps the first error.
type hexReader struct {
	err error
}

// proofObject is a proof in its JSON form.
type proofObject struct {
	Version     int         `json:"version"`
	Certificate certificate `json:"certificate"`
	Salt        string      `json:"salt"`
	Transaction string      `json:"transaction"`
	BlockHash   string      `json:"block_hash"`
}

// Check reports whether proof shows that signed is under the record that the proof's transaction carries.
// It follows steps 1 to 5 of the verification in spec/protocols/audit-anchor.md, and confirms the transaction's ID.
// It returns ErrProof when the proof does not show that, and ErrSigned when signed is empty.
// A member that the proof format does not define is ignored.
// NOTE: Check reads no chain, so a nil error does not show the receipt's age.
// The caller must confirm that the block the claim names holds the transaction and is settled,
// and should take the block's time from the chain.
func Check(proof []byte, signed Signed) (Claim, error) {
	var object proofObject
	if err := json.Unmarshal(proof, &object); err != nil {
		return Claim{}, refuse("not a well-formed proof")
	}
	cert := object.Certificate
	switch {
	case object.Version != proofVersion:
		return Claim{}, refuse("not version 1 of the proof format")
	case cert.Format != certificateFormat:
		return Claim{}, refuse("certificate is in another format")
	case cert.Merkle.TreeAlg != treeAlgorithm:
		return Claim{}, refuse("certificate is for another kind of tree")
	case cert.Anchor.Chain != certificateChain || cert.Anchor.MetadataLabel != MetadataLabel:
		return Claim{}, refuse("certificate is for another chain or metadata label")
	case cert.Anchor.Network == "":
		return Claim{}, refuse("certificate names no network")
	case cert.Anchor.BlockHeight == nil || cert.Anchor.Slot == nil:
		return Claim{}, refuse("certificate names no block height or no slot")
	case len(cert.Items) != 1:
		return Claim{}, refuse("certificate does not have exactly one item")
	case cert.Merkle.TreeSize == 0 || cert.Merkle.TreeSize > math.MaxUint32:
		return Claim{}, refuse("tree size is outside the range a record can state")
	}
	item := cert.Items[0]
	if item.Index >= cert.Merkle.TreeSize || len(item.Proof) > maxPathLength {
		return Claim{}, refuse("item is not a leaf of a tree of the stated size")
	}

	read := hexReader{}
	salt := read.hash("salt", object.Salt)
	blockHash := read.hash("block hash", object.BlockHash)
	transaction := read.bytes("transaction", object.Transaction)
	transactionID := read.hash("transaction ID", cert.Anchor.TxHash)
	root := read.hash("root", cert.Merkle.Root)
	statedLeaf := read.hash("leaf", item.Leaf)
	path := make([][sha256.Size]byte, 0, len(item.Proof))
	for _, written := range item.Proof {
		path = append(path, read.hash("path", written))
	}
	if read.err != nil {
		return Claim{}, read.err
	}

	leaf, err := receiptLeaf(salt, signed)
	if err != nil {
		return Claim{}, err
	}
	if leaf != statedLeaf {
		return Claim{}, refuse("leaf is not the leaf of this receipt")
	}
	if got, ok := rootFromPath(leaf, item.Index, cert.Merkle.TreeSize, path); !ok || got != root {
		return Claim{}, refuse("path does not lead from the leaf to the root")
	}

	carried, err := carriedRecord(transaction)
	if err != nil {
		return Claim{}, fmt.Errorf("%w: %w", ErrProof, err)
	}
	// A record has one canonical form, so equal bytes mean the same root and size and nothing else.
	// The conversion cannot overflow because the tree size is checked above.
	if !bytes.Equal(carried.record, recordBody(root, uint32(cert.Merkle.TreeSize))) {
		return Claim{}, refuse("transaction does not carry a record of this root and size alone")
	}
	if carried.id != transactionID {
		return Claim{}, refuse("transaction is not the one the certificate names")
	}

	return Claim{
		BlockHash:     blockHash,
		BlockHeight:   *cert.Anchor.BlockHeight,
		Network:       cert.Anchor.Network,
		Slot:          *cert.Anchor.Slot,
		TransactionID: transactionID,
	}, nil
}

// Proof returns the proof for a receipt of the batch, as JSON.
// The receipt is named by its place in the list that NewBatch was given.
// It returns ErrNoReceipt when the batch has no receipt at that place, and ErrInclusion when inclusion's
// transaction does not carry the batch's record, or its network or block time cannot be stated.
// NOTE: The batch cannot check the block, so inclusion must come from the chain.
func (b *Batch) Proof(receipt int, inclusion Inclusion) ([]byte, error) {
	if receipt < 0 || receipt >= len(b.placed) {
		return nil, ErrNoReceipt
	}
	blockTime := inclusion.BlockTime.Unix()
	if inclusion.Network == "" || blockTime < 0 || blockTime >= maxBlockTime {
		return nil, fmt.Errorf("%w: no network, or a block time outside the years 1970 to 9999", ErrInclusion)
	}
	carried, err := carriedRecord(inclusion.Transaction)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInclusion, err)
	}
	if !bytes.Equal(carried.record, b.Record()) {
		return nil, fmt.Errorf("%w: transaction carries another record", ErrInclusion)
	}

	placed := b.placed[receipt]
	// A position is below maxLeaves, so it fits in an int.
	position := int(placed.position)
	var path []string
	for _, hash := range treePath(b.leaves, position) {
		path = append(path, hex.EncodeToString(hash[:]))
	}

	return json.Marshal(proofObject{
		Version: proofVersion,
		Certificate: certificate{
			Format: certificateFormat,
			Anchor: certificateAnchor{
				Chain:         certificateChain,
				Network:       inclusion.Network,
				TxHash:        hex.EncodeToString(carried.id[:]),
				MetadataLabel: MetadataLabel,
				BlockTime:     blockTime,
				BlockTimeISO:  inclusion.BlockTime.UTC().Format(certificateTimeLayout),
				BlockHeight:   &inclusion.BlockHeight,
				Slot:          &inclusion.Slot,
			},
			Merkle: certificateMerkle{
				TreeAlg:  treeAlgorithm,
				Root:     hex.EncodeToString(b.root[:]),
				TreeSize: uint64(len(b.leaves)),
			},
			Items: []certificateItem{{
				Leaf:     hex.EncodeToString(b.leaves[position][:]),
				Index:    uint64(placed.position),
				Proof:    path,
				Verified: true,
			}},
			Claim: certificateClaim,
			Verification: certificateVerification{
				Method:              certificateMethod,
				RequiresIssuerTrust: false,
				TimeAssertedBy:      certificateTimeAuthority,
			},
		},
		Salt:        hex.EncodeToString(placed.salt[:]),
		Transaction: hex.EncodeToString(inclusion.Transaction),
		BlockHash:   hex.EncodeToString(inclusion.BlockHash[:]),
	})
}

// bytes returns the bytes that written is the hex of, in either case, and must not be empty.
func (r *hexReader) bytes(name string, written string) []byte {
	decoded, err := hex.DecodeString(written)
	if (err != nil || len(decoded) == 0) && r.err == nil {
		r.err = refuse(name + " is not hex")
	}

	return decoded
}

// hash returns the hash that written is the hex of.
func (r *hexReader) hash(name string, written string) [sha256.Size]byte {
	decoded := r.bytes(name, written)
	if len(decoded) != sha256.Size {
		if r.err == nil {
			r.err = refuse(name + " is not the hex of 32 bytes")
		}

		return [sha256.Size]byte{}
	}

	return [sha256.Size]byte(decoded)
}

// refuse returns ErrProof with the reason a proof is refused.
func refuse(reason string) error {
	return fmt.Errorf("%w: %s", ErrProof, reason)
}

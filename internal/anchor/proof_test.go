package anchor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/blake2b"
)

// anchored returns where a transaction that carries the record of batch could be on chain.
func anchored(t *testing.T, batch *Batch) Inclusion {
	t.Helper()

	// {309: the chunk array}, in the tagged form of auxiliary data.
	auxiliary := append(unhex(t, "d90103a100a1190135"), batch.Metadatum()...)
	hash := blake2b.Sum256(auxiliary)
	// {0: [], 1: [], 2: 0, 7: the hash of the auxiliary data}
	body := append(unhex(t, "a40080018002000758"+"20"), hash[:]...)

	return Inclusion{
		BlockHash:   [sha256.Size]byte{0xb1, 0x0c},
		BlockHeight: 4_100_200,
		BlockTime:   time.Date(2026, time.December, 28, 21, 30, 5, 0, time.UTC),
		Network:     "preprod",
		Slot:        91_000_333,
		Transaction: wholeTransaction(t, body, auxiliary),
	}
}

// edited returns proof with edit applied to its members.
func edited(t *testing.T, proof []byte, edit func(members map[string]any)) []byte {
	t.Helper()

	var members map[string]any
	require.NoError(t, json.Unmarshal(proof, &members))
	edit(members)

	out, err := json.Marshal(members)
	require.NoError(t, err)

	return out
}

// member returns the object under each of names in turn, starting from members.
func member(t *testing.T, members map[string]any, names ...string) map[string]any {
	t.Helper()

	for _, name := range names {
		next, ok := members[name].(map[string]any)
		require.True(t, ok, "%s is not an object", name)
		members = next
	}

	return members
}

// onlyItem returns the one item of the certificate in members.
func onlyItem(t *testing.T, members map[string]any) map[string]any {
	t.Helper()

	items, ok := member(t, members, "certificate")["items"].([]any)
	require.True(t, ok)
	require.Len(t, items, 1)
	item, ok := items[0].(map[string]any)
	require.True(t, ok)

	return item
}

func TestBatchProof(t *testing.T) {
	tests := map[string]struct {
		receipts int
	}{
		"one receipt":                       {receipts: 1},
		"a few receipts":                    {receipts: 5},
		"more receipts than the least size": {receipts: 1030},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			receipts := signedReceipts(t, tc.receipts)
			batch, err := NewBatch(randomStream(t, 3), receipts)
			require.NoError(t, err)
			inclusion := anchored(t, batch)

			carried, err := carriedRecord(inclusion.Transaction)
			require.NoError(t, err)
			for i, signed := range receipts {
				proof, err := batch.Proof(nameOf(t, signed), inclusion)
				require.NoError(t, err)

				claim, err := Check(proof, signed)
				require.NoError(t, err)
				require.Equal(t, Claim{
					BlockHash:     inclusion.BlockHash,
					BlockHeight:   inclusion.BlockHeight,
					Network:       "preprod",
					Slot:          inclusion.Slot,
					TransactionID: carried.id,
				}, claim)

				// A proof is for one receipt.
				other := receipts[(i+1)%len(receipts)]
				if len(receipts) > 1 {
					_, err = Check(proof, other)
					require.ErrorIs(t, err, ErrProof)
				}
			}
		})
	}
}

func TestBatchProof_Certificate(t *testing.T) {
	receipts := signedReceipts(t, 4)
	batch, err := NewBatch(randomStream(t, 3), receipts)
	require.NoError(t, err)
	inclusion := anchored(t, batch)

	proof, err := batch.Proof(nameOf(t, receipts[2]), inclusion)
	require.NoError(t, err)

	var members map[string]any
	require.NoError(t, json.Unmarshal(proof, &members))
	require.ElementsMatch(t, []string{"version", "certificate", "salt", "transaction", "block_hash"}, keys(t, members))
	require.InDelta(t, 1, members["version"], 0)
	require.Equal(t, hex.EncodeToString(inclusion.Transaction), members["transaction"])
	require.Equal(t, hex.EncodeToString(inclusion.BlockHash[:]), members["block_hash"])
	require.Equal(t, hex.EncodeToString(batch.placed[2].salt[:]), members["salt"])

	// The certificate holds what the inclusion certificate's specification requires, and nothing it forbids.
	certificate := member(t, members, "certificate")
	require.Equal(t, "label-309-inclusion-certificate-v1", certificate["format"])
	require.NotEmpty(t, certificate["claim"])
	require.NotContains(t, certificate["claim"], "qualified")

	anchor := member(t, certificate, "anchor")
	carried, err := carriedRecord(inclusion.Transaction)
	require.NoError(t, err)
	require.Equal(t, "cardano", anchor["chain"])
	require.Equal(t, "preprod", anchor["network"])
	require.Equal(t, hex.EncodeToString(carried.id[:]), anchor["tx_hash"])
	require.InDelta(t, 309, anchor["metadata_label"], 0)
	require.InDelta(t, inclusion.BlockTime.Unix(), anchor["block_time"], 0)
	require.Equal(t, "2026-12-28T21:30:05.000Z", anchor["block_time_iso"])
	require.InDelta(t, inclusion.BlockHeight, anchor["block_height"], 0)
	require.InDelta(t, inclusion.Slot, anchor["slot"], 0)

	merkle := member(t, certificate, "merkle")
	root := batch.root
	require.Equal(t, "rfc9162-sha256", merkle["tree_alg"])
	require.Equal(t, hex.EncodeToString(root[:]), merkle["root"])
	require.InDelta(t, 1024, merkle["tree_size"], 0)

	verification := member(t, certificate, "verification")
	require.NotEmpty(t, verification["method"])
	require.Contains(t, verification["time_asserted_by"], "Cardano")

	// A reader of certificates that knows nothing of receipts gets the root from the item alone.
	item := onlyItem(t, members)
	require.Equal(t, true, item["verified"])
	position := batch.placed[2].position
	require.InDelta(t, position, item["index"], 0)
	leaf, ok := item["leaf"].(string)
	require.True(t, ok)
	require.Equal(t, hex.EncodeToString(batch.leaves[position][:]), leaf)

	written, ok := item["proof"].([]any)
	require.True(t, ok)
	path := make([]string, 0, len(written))
	for _, hash := range written {
		text, ok := hash.(string)
		require.True(t, ok)
		require.Equal(t, strings.ToLower(text), text)
		path = append(path, text)
	}
	got, ok := rootFromPath(digest(t, leaf), uint64(position), 1024, digests(t, path))
	require.True(t, ok)
	require.Equal(t, root, got)
}

func TestBatchProof_Faults(t *testing.T) {
	batch, err := NewBatch(randomStream(t, 3), signedReceipts(t, 2))
	require.NoError(t, err)
	other, err := NewBatch(randomStream(t, 4), signedReceipts(t, 2))
	require.NoError(t, err)
	good := anchored(t, batch)

	tests := map[string]struct {
		edit    func(inclusion *Inclusion)
		receipt *Signed
		wantErr error
	}{
		"a receipt the batch does not hold": {
			receipt: &Signed{Receipt: []byte{1}, Signature: []byte{2}},
			wantErr: ErrNoReceipt,
		},
		"no network": {
			edit:    func(inclusion *Inclusion) { inclusion.Network = "" },
			wantErr: ErrInclusion,
		},
		"a block time before 1970": {
			edit:    func(inclusion *Inclusion) { inclusion.BlockTime = time.Unix(-1, 0) },
			wantErr: ErrInclusion,
		},
		"a block time after the year 9999": {
			edit:    func(inclusion *Inclusion) { inclusion.BlockTime = time.Unix(253402300800, 0) },
			wantErr: ErrInclusion,
		},
		"the transaction of another batch": {
			edit:    func(inclusion *Inclusion) { inclusion.Transaction = anchored(t, other).Transaction },
			wantErr: ErrInclusion,
		},
		"a transaction cut short": {
			edit:    func(inclusion *Inclusion) { inclusion.Transaction = inclusion.Transaction[:40] },
			wantErr: ErrInclusion,
		},
		"no transaction": {
			edit:    func(inclusion *Inclusion) { inclusion.Transaction = nil },
			wantErr: ErrInclusion,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			inclusion := good
			if tc.edit != nil {
				tc.edit(&inclusion)
			}

			name := nameOf(t, signedReceipts(t, 1)[0])
			if tc.receipt != nil {
				name = nameOf(t, *tc.receipt)
			}

			proof, err := batch.Proof(name, inclusion)
			require.ErrorIs(t, err, tc.wantErr)
			require.Nil(t, proof)
		})
	}
}

func TestCheck_Faults(t *testing.T) {
	receipts := signedReceipts(t, 3)
	batch, err := NewBatch(randomStream(t, 3), receipts)
	require.NoError(t, err)
	inclusion := anchored(t, batch)
	signed := receipts[1]
	good, err := batch.Proof(nameOf(t, signed), inclusion)
	require.NoError(t, err)
	_, err = Check(good, signed)
	require.NoError(t, err)

	// Another batch of the same receipts, and the proof and transaction of the same receipt in it.
	otherBatch, err := NewBatch(randomStream(t, 4), receipts)
	require.NoError(t, err)
	otherInclusion := anchored(t, otherBatch)
	otherProof, err := otherBatch.Proof(nameOf(t, signed), otherInclusion)
	require.NoError(t, err)
	var otherMembers map[string]any
	require.NoError(t, json.Unmarshal(otherProof, &otherMembers))

	certificate := func(members map[string]any, names ...string) map[string]any {
		return member(t, members, append([]string{"certificate"}, names...)...)
	}
	flipFirst := func(text any) string {
		written, ok := text.(string)
		require.True(t, ok)
		if written[0] == '0' {
			return "1" + written[1:]
		}

		return "0" + written[1:]
	}

	tests := map[string]func(members map[string]any){
		"another version":     func(m map[string]any) { m["version"] = 2 },
		"no version":          func(m map[string]any) { delete(m, "version") },
		"a version as text":   func(m map[string]any) { m["version"] = "1" },
		"another format":      func(m map[string]any) { certificate(m)["format"] = "label-309-inclusion-certificate-v2" },
		"another tree":        func(m map[string]any) { certificate(m, "merkle")["tree_alg"] = "rfc9162-sha512" },
		"another chain":       func(m map[string]any) { certificate(m, "anchor")["chain"] = "bitcoin" },
		"another label":       func(m map[string]any) { certificate(m, "anchor")["metadata_label"] = 310 },
		"no network":          func(m map[string]any) { certificate(m, "anchor")["network"] = "" },
		"no block height":     func(m map[string]any) { delete(certificate(m, "anchor"), "block_height") },
		"a null block height": func(m map[string]any) { certificate(m, "anchor")["block_height"] = nil },
		"no slot":             func(m map[string]any) { delete(certificate(m, "anchor"), "slot") },
		"a negative slot":     func(m map[string]any) { certificate(m, "anchor")["slot"] = -1 },
		"no items":            func(m map[string]any) { certificate(m)["items"] = []any{} },
		"two items":           func(m map[string]any) { certificate(m)["items"] = []any{onlyItem(t, m), onlyItem(t, m)} },
		"no certificate":      func(m map[string]any) { delete(m, "certificate") },
		"another salt":        func(m map[string]any) { m["salt"] = flipFirst(m["salt"]) },
		"a short salt":        func(m map[string]any) { m["salt"] = "00" },
		"a salt that is not hex": func(m map[string]any) {
			m["salt"] = "zz" + flipFirst(m["salt"])[2:]
		},
		"a salt with a space": func(m map[string]any) {
			m["salt"] = " " + flipFirst(m["salt"])[1:]
		},
		"another leaf":           func(m map[string]any) { onlyItem(t, m)["leaf"] = flipFirst(onlyItem(t, m)["leaf"]) },
		"another index":          func(m map[string]any) { onlyItem(t, m)["index"] = (batch.placed[1].position + 1) % 1024 },
		"an index past the tree": func(m map[string]any) { onlyItem(t, m)["index"] = 1024 },
		"a negative index":       func(m map[string]any) { onlyItem(t, m)["index"] = -1 },
		"an index with a fraction": func(m map[string]any) {
			onlyItem(t, m)["index"] = float64(batch.placed[1].position) + 0.5
		},
		"no path": func(m map[string]any) { onlyItem(t, m)["proof"] = []any{} },
		"a path with a changed hash": func(m map[string]any) {
			path, ok := onlyItem(t, m)["proof"].([]any)
			require.True(t, ok)
			path[3] = flipFirst(path[3])
		},
		"a path longer than any tree": func(m map[string]any) {
			path, ok := onlyItem(t, m)["proof"].([]any)
			require.True(t, ok)
			for len(path) <= 32 {
				path = append(path, path[0])
			}
			onlyItem(t, m)["proof"] = path
		},
		"another root":           func(m map[string]any) { certificate(m, "merkle")["root"] = flipFirst(certificate(m, "merkle")["root"]) },
		"a tree of no leaves":    func(m map[string]any) { certificate(m, "merkle")["tree_size"] = 0 },
		"a tree larger than any": func(m map[string]any) { certificate(m, "merkle")["tree_size"] = 1 << 32 },
		"a smaller tree":         func(m map[string]any) { certificate(m, "merkle")["tree_size"] = 1023 },
		"another transaction ID": func(m map[string]any) {
			certificate(m, "anchor")["tx_hash"] = flipFirst(certificate(m, "anchor")["tx_hash"])
		},
		"no transaction":          func(m map[string]any) { m["transaction"] = "" },
		"a transaction cut short": func(m map[string]any) { m["transaction"] = hex.EncodeToString(inclusion.Transaction[:40]) },
		"another block hash size": func(m map[string]any) { m["block_hash"] = "b10c" },
		"the transaction of another batch": func(m map[string]any) {
			m["transaction"] = otherMembers["transaction"]
		},
		"the transaction and its ID of another batch": func(m map[string]any) {
			m["transaction"] = otherMembers["transaction"]
			certificate(m, "anchor")["tx_hash"] = certificate(otherMembers, "anchor")["tx_hash"]
		},
		"the certificate of another batch": func(m map[string]any) {
			// The leaf differs because each batch draws its own salt.
			m["certificate"] = otherMembers["certificate"]
		},
	}

	for name, edit := range tests {
		t.Run(name, func(t *testing.T) {
			claim, err := Check(edited(t, good, edit), signed)
			require.ErrorIs(t, err, ErrProof)
			require.Zero(t, claim)
		})
	}

	t.Run("a tree size the path also fits", func(t *testing.T) {
		// A path does not always fix the size of its tree, so the record on chain must.
		// The record states 1,024 leaves, so another size is refused whether or not the path fits it.
		for _, size := range []int{1025, 2048, 513} {
			_, err := Check(
				edited(t, good, func(m map[string]any) { certificate(m, "merkle")["tree_size"] = size }),
				signed,
			)
			require.ErrorIs(t, err, ErrProof)
		}
	})

	t.Run("bytes that are not a proof", func(t *testing.T) {
		for _, proof := range []string{"", "null", "[]", `"proof"`, "{", "{}", string(good) + "{}", string(good[:len(good)-1])} {
			_, err := Check([]byte(proof), signed)
			require.ErrorIs(t, err, ErrProof, "%q", proof)
		}
	})

	t.Run("a member given twice", func(t *testing.T) {
		twice := `{"version":2,` + string(good[1:])
		_, err := Check([]byte(twice), signed)
		require.ErrorIs(t, err, ErrProof)
	})

	t.Run("a receipt that differs", func(t *testing.T) {
		changed := Signed{Receipt: append([]byte{0}, signed.Receipt...), Signature: signed.Signature}
		_, err := Check(good, changed)
		require.ErrorIs(t, err, ErrProof)

		changed = Signed{Receipt: signed.Receipt, Signature: append([]byte{0}, signed.Signature...)}
		_, err = Check(good, changed)
		require.ErrorIs(t, err, ErrProof)

		_, err = Check(good, Signed{})
		require.ErrorIs(t, err, ErrSigned)
	})
}

func TestCheck_Tolerated(t *testing.T) {
	receipts := signedReceipts(t, 3)
	batch, err := NewBatch(randomStream(t, 3), receipts)
	require.NoError(t, err)
	good, err := batch.Proof(nameOf(t, receipts[0]), anchored(t, batch))
	require.NoError(t, err)
	want, err := Check(good, receipts[0])
	require.NoError(t, err)

	upper := func(text any) string {
		written, ok := text.(string)
		require.True(t, ok)

		return strings.ToUpper(written)
	}

	tests := map[string]func(members map[string]any){
		"hex in upper case": func(m map[string]any) {
			item := onlyItem(t, m)
			item["leaf"] = upper(item["leaf"])
			m["salt"] = upper(m["salt"])
			m["transaction"] = upper(m["transaction"])
			merkle := member(t, m, "certificate", "merkle")
			merkle["root"] = upper(merkle["root"])
		},
		"a member this version does not define": func(m map[string]any) {
			m["note"] = "kept beside the receipt"
			member(t, m, "certificate", "anchor")["explorer_urls"] = []any{"https://example.org"}
			onlyItem(t, m)["label"] = "receipt"
		},
		"the producer's own verdict, which is not trusted": func(m map[string]any) {
			onlyItem(t, m)["verified"] = false
		},
		"a block time that the certificate states, which is not trusted": func(m map[string]any) {
			member(t, m, "certificate", "anchor")["block_time"] = 0
		},
	}

	for name, edit := range tests {
		t.Run(name, func(t *testing.T) {
			claim, err := Check(edited(t, good, edit), receipts[0])
			require.NoError(t, err)
			require.Equal(t, want, claim)
		})
	}
}

// keys returns the names of members.
func keys(t *testing.T, members map[string]any) []string {
	t.Helper()

	names := make([]string, 0, len(members))
	for name := range members {
		names = append(names, name)
	}

	return names
}

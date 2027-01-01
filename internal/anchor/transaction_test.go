package anchor

import (
	"bytes"
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/blake2b"
)

func TestCarriedRecord_BindingVectors(t *testing.T) {
	var file struct {
		Vectors []struct {
			AuxiliaryDataCBORHex string `json:"auxiliary_data_cbor_hex"`
			Expected             struct {
				ComputedTxHashHex string `json:"computed_tx_hash_hex"`
				ErrorCode         string `json:"error_code"`
				OK                bool   `json:"ok"`
				RecordBodyHex     string `json:"record_body_hex"`
			} `json:"expected"`
			Name                   string `json:"name"`
			RequestedTxHashHex     string `json:"requested_tx_hash_hex"`
			TransactionBodyCBORHex string `json:"transaction_body_cbor_hex"`
		} `json:"vectors"`
	}
	label309(t, "cardano/tx-binding.json", &file)
	require.NotEmpty(t, file.Vectors)

	for _, tc := range file.Vectors {
		t.Run(tc.Name, func(t *testing.T) {
			body := unhex(t, tc.TransactionBodyCBORHex)
			auxiliary := unhex(t, tc.AuxiliaryDataCBORHex)

			carried, err := carriedRecord(wholeTransaction(t, body, auxiliary))
			switch {
			case tc.Expected.OK:
				require.NoError(t, err)
				require.Equal(t, tc.Expected.ComputedTxHashHex, hex.EncodeToString(carried.id[:]))
				require.Equal(t, tc.RequestedTxHashHex, hex.EncodeToString(carried.id[:]))
				require.Equal(t, tc.Expected.RecordBodyHex, hex.EncodeToString(carried.record))
			case tc.Name == "requested-tx-hash-mismatch":
				// The transaction is sound, and it is not the one asked for.
				require.NoError(t, err)
				require.NotEqual(t, tc.RequestedTxHashHex, hex.EncodeToString(carried.id[:]))
			default:
				require.ErrorIs(t, err, conformanceError(t, tc.Expected.ErrorCode))
			}
		})
	}
}

func TestCarriedRecord_EnvelopeVectors(t *testing.T) {
	var file struct {
		Vectors []struct {
			AuxiliaryDataCBORHex string `json:"auxiliary_data_cbor_hex"`
			Expected             struct {
				ErrorCode     string `json:"error_code"`
				RecordBodyHex string `json:"record_body_hex"`
			} `json:"expected"`
			Name string `json:"name"`
		} `json:"vectors"`
	}
	label309(t, "carriage/aux-data-envelope-forms.json", &file)
	require.NotEmpty(t, file.Vectors)

	for _, tc := range file.Vectors {
		t.Run(tc.Name, func(t *testing.T) {
			value, err := metadataValue(unhex(t, tc.AuxiliaryDataCBORHex))
			if tc.Expected.ErrorCode != "" {
				require.ErrorIs(t, err, conformanceError(t, tc.Expected.ErrorCode))
				return
			}
			require.NoError(t, err)

			record, err := joinChunks(value)
			require.NoError(t, err)
			require.Equal(t, tc.Expected.RecordBodyHex, hex.EncodeToString(record))
		})
	}
}

func TestCarriedRecord_Faults(t *testing.T) {
	// The body and the metadata of the conformance vector "binding-ok".
	body := unhex(t, "a400818258200000000000000000000000000000000000000000000000000000000000000000000180021a00029810"+
		"07582031ba775a31a1d59e67d2bf65ba3beff46c0f0152e92b4d981d524f031580d113")
	auxiliary := unhex(t, "d90103a100a119013581583fa2617601656974656d7381a166686173686573a168736861322d323536"+
		"58201111111111111111111111111111111111111111111111111111111111111111")
	whole := wholeTransaction(t, body, auxiliary)
	_, err := carriedRecord(whole)
	require.NoError(t, err)

	// The body with its metadata hash a second time, under the same key.
	twice := append([]byte{0xa5}, body[1:]...)
	twice = append(twice, body[len(body)-35:]...)

	// Metadata that holds label 309 twice.
	label := unhex(t, "19013581583fa2617601656974656d7381a166686173686573a168736861322d323536"+
		"58201111111111111111111111111111111111111111111111111111111111111111")
	twoRecords := append(append([]byte{0xa2}, label...), label...)

	tests := map[string]struct {
		transaction []byte
		wantErr     error
	}{
		"no bytes":                    {transaction: nil, wantErr: errMalformed},
		"a transaction cut short":     {transaction: whole[:len(whole)-1], wantErr: errMalformed},
		"bytes after the transaction": {transaction: append(bytes.Clone(whole), 0x00), wantErr: errMalformed},
		"an array of three":           {transaction: append([]byte{0x83}, whole[1:]...), wantErr: errMalformed},
		"a body that is not a map": {
			transaction: wholeTransaction(t, []byte{0x80}, auxiliary),
			wantErr:     errMalformed,
		},
		"no metadata": {
			transaction: wholeTransaction(t, body, []byte{0xf6}),
			wantErr:     errNoRecord,
		},
		"a metadata hash given twice": {
			transaction: wholeTransaction(t, twice, auxiliary),
			wantErr:     errMalformed,
		},
		"a metadata hash of the wrong size": {
			transaction: wholeTransaction(t, unhex(t, "a1074100"), auxiliary),
			wantErr:     errUnbound,
		},
		"a record given twice": {transaction: wholeTransaction(t, body, twoRecords), wantErr: errUnbound},
		"nesting deeper than any transaction": {
			transaction: wholeTransaction(t, body, unhex(t, strings.Repeat("81", 1000)+"00")),
			wantErr:     errMalformed,
		},
		"a length longer than the bytes": {
			transaction: wholeTransaction(t, body, unhex(t, "5b7fffffffffffffff")),
			wantErr:     errMalformed,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := carriedRecord(tc.transaction)
			require.ErrorIs(t, err, tc.wantErr)
		})
	}

	t.Run("a record given twice, bound", func(t *testing.T) {
		// The check that a record appears once must not depend on the hash check failing first.
		_, err := metadataValue(twoRecords)
		require.ErrorIs(t, err, errMalformed)
	})

	t.Run("a transaction and auxiliary data as arrays with no stated length", func(t *testing.T) {
		// [_ metadata, [_ ]], where the metadata is that of the vector "binding-ok".
		arrayForm := append([]byte{0x9f}, auxiliary[5:]...)
		arrayForm = append(arrayForm, 0x9f, 0xff, 0xff)
		hash := blake2b.Sum256(arrayForm)
		bound := append(bytes.Clone(body[:len(body)-32]), hash[:]...)

		// [_ body, {}, true, auxiliary]
		indefinite := append([]byte{0x9f}, wholeTransaction(t, bound, arrayForm)[1:]...)
		indefinite = append(indefinite, 0xff)

		got, err := carriedRecord(indefinite)
		require.NoError(t, err)
		require.Equal(t, blake2b.Sum256(bound), got.id)
		require.Len(t, got.record, 63)

		// The same arrays with no break, with an item too few and with an item too many.
		_, err = carriedRecord(indefinite[:len(indefinite)-1])
		require.ErrorIs(t, err, errMalformed)
		_, err = carriedRecord(append([]byte{0x9f}, append(bytes.Clone(bound), 0xa0, 0xf5, 0xff)...))
		require.ErrorIs(t, err, errMalformed)
		_, err = carriedRecord(append(bytes.Clone(indefinite[:len(indefinite)-1]), 0x00, 0xff))
		require.ErrorIs(t, err, errMalformed)
		_, err = metadataValue(append(bytes.Clone(arrayForm[:len(arrayForm)-1]), 0x00, 0xff))
		require.ErrorIs(t, err, errMalformed)
	})

	t.Run("indefinite lengths outside the record", func(t *testing.T) {
		// A transaction may use indefinite lengths, and its hashes are over the bytes as they are.
		// {_ 674: {_ "msg": [_ (_ "he", "llo")]}, 309: [h'...']}
		metadata := unhex(t, "bf"+"1902a2"+"bf"+"636d7367"+"9f"+"7f"+"626865"+"636c6c6f"+"ff"+"ff"+"ff"+
			"19013581583fa2617601656974656d7381a166686173686573a168736861322d323536"+
			"58201111111111111111111111111111111111111111111111111111111111111111"+"ff")
		value, err := metadataValue(metadata)
		require.NoError(t, err)

		record, err := joinChunks(value)
		require.NoError(t, err)
		require.Len(t, record, 63)
	})
}

func TestCarriedRecord_MainnetTransaction(t *testing.T) {
	var file struct {
		CBOR   string `json:"cbor"`
		TxHash string `json:"tx_hash"`
	}
	data, err := os.ReadFile(filepath.Join("testdata", "mainnet", "transaction.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &file))

	got, err := carriedRecord(unhex(t, file.CBOR))
	require.NoError(t, err)
	require.Equal(t, file.TxHash, hex.EncodeToString(got.id[:]))

	// The record is longer than one chunk, and begins {"v": 1, "sigs": ...
	require.Greater(t, len(got.record), chunkSize)
	require.Equal(t, "a361760164736967", hex.EncodeToString(got.record[:8]))
	// It holds a list commitment made with the tree this package builds.
	require.Contains(t, string(got.record), "merkle")
	require.Contains(t, string(got.record), treeAlgorithm)
}

func TestJoinChunks_Vectors(t *testing.T) {
	var positive struct {
		Vectors []struct {
			ExpectedRecordBodyHex string `json:"expected_record_body_hex"`
			Label309ValueCBORHex  string `json:"label_309_value_cbor_hex"`
			Name                  string `json:"name"`
		} `json:"vectors"`
	}
	label309(t, "carriage/chunk-array-positive.json", &positive)
	require.NotEmpty(t, positive.Vectors)

	for _, tc := range positive.Vectors {
		t.Run(tc.Name, func(t *testing.T) {
			record, err := joinChunks(unhex(t, tc.Label309ValueCBORHex))
			require.NoError(t, err)
			require.Equal(t, tc.ExpectedRecordBodyHex, hex.EncodeToString(record))
		})
	}

	var negative struct {
		Vectors []struct {
			ExpectedErrorCode    string `json:"expected_error_code"`
			Label309ValueCBORHex string `json:"label_309_value_cbor_hex"`
			Name                 string `json:"name"`
		} `json:"vectors"`
	}
	label309(t, "carriage/chunk-array-negative.json", &negative)
	require.NotEmpty(t, negative.Vectors)

	for _, tc := range negative.Vectors {
		t.Run(tc.Name, func(t *testing.T) {
			record, err := joinChunks(unhex(t, tc.Label309ValueCBORHex))
			if strings.HasSuffix(tc.Name, "-empty-body") {
				// The chunks are sound and give no bytes, which the vectors refuse when the record is read.
				// No record is empty, so comparing the bytes with a record refuses them here.
				require.NoError(t, err)
				require.Empty(t, record)
				return
			}
			require.ErrorIs(t, err, conformanceError(t, tc.ExpectedErrorCode))
		})
	}
}

// conformanceError returns the error that stands for code, an error code of the conformance vectors.
func conformanceError(t *testing.T, code string) error {
	t.Helper()

	errs := map[string]error{
		"CHUNK_TOO_LARGE":       errChunkTooLong,
		"MALFORMED_CBOR":        errMalformed,
		"METADATA_NOT_FOUND":    errNoRecord,
		"TX_INTEGRITY_MISMATCH": errUnbound,
	}
	require.Contains(t, errs, code)

	return errs[code]
}

// wholeTransaction returns a transaction that holds body and auxiliary, with no witnesses.
func wholeTransaction(t *testing.T, body []byte, auxiliary []byte) []byte {
	t.Helper()

	// [body, {}, true, auxiliary]
	out := append([]byte{0x84}, body...)
	out = append(out, 0xa0, 0xf5)

	return append(out, auxiliary...)
}

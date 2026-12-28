package anchor

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/blake2b"
)

const (
	// auxiliaryMetadataKey is the key of the metadata in tagged auxiliary data.
	auxiliaryMetadataKey = 0

	// auxiliaryTag is the tag of auxiliary data in its keyed form.
	auxiliaryTag = 259

	// bodyAuxiliaryHashKey is the key of the auxiliary data hash in a transaction body.
	bodyAuxiliaryHashKey = 7

	// transactionLength is the number of items in a transaction: body, witnesses, validity and auxiliary data.
	transactionLength = 4
)

var (
	// errChunkTooLong means a byte string of a record's chunk array is longer than the ledger accepts.
	errChunkTooLong = errors.New("a chunk of the record is longer than 64 bytes")

	// errMalformed means bytes are not CBOR, or not the CBOR of what they should be.
	errMalformed = errors.New("not well-formed")

	// errNoRecord means a transaction's metadata holds nothing under MetadataLabel.
	errNoRecord = errors.New("transaction carries no record")

	// errUnbound means a transaction's body does not commit to the metadata beside it.
	errUnbound = errors.New("transaction does not commit to its metadata")
)

// carried is what a transaction's own bytes say about the record it carries.
type carried struct {
	// id is the transaction's ID.
	id [sha256.Size]byte

	// record is the bytes of the record under MetadataLabel.
	record []byte
}

// carriedRecord returns the ID of transaction and the record that it commits to.
// Both hashes are taken over the bytes as given, because a transaction need not be in canonical form.
func carriedRecord(transaction []byte) (carried, error) {
	reader := cborReader{rest: transaction}
	var body []byte
	var auxiliary []byte
	err := reader.array(transactionLength, func() error {
		var err error
		if body, err = reader.item(); err != nil {
			return err
		}
		// The witnesses and the validity flag play no part.
		for range 2 {
			if err := reader.skip(1); err != nil {
				return err
			}
		}
		auxiliary, err = reader.item()

		return err
	})
	if err != nil {
		return carried{}, err
	}
	if len(reader.rest) != 0 {
		return carried{}, fmt.Errorf("%w: bytes after the transaction", errMalformed)
	}

	committed, err := auxiliaryHash(body)
	if err != nil {
		return carried{}, err
	}
	if bytes.Equal(auxiliary, []byte{nullByte}) {
		return carried{}, errNoRecord
	}
	if actual := blake2b.Sum256(auxiliary); !bytes.Equal(committed, actual[:]) {
		return carried{}, errUnbound
	}

	value, err := metadataValue(auxiliary)
	if err != nil {
		return carried{}, err
	}
	record, err := joinChunks(value)
	if err != nil {
		return carried{}, err
	}

	return carried{id: blake2b.Sum256(body), record: record}, nil
}

// auxiliaryHash returns the auxiliary data hash that body, a transaction body, states.
// It returns nil when body states none.
func auxiliaryHash(body []byte) ([]byte, error) {
	var hash []byte
	found := false

	reader := cborReader{rest: body}
	err := reader.uintMap(func(key uint64) error {
		if key != bodyAuxiliaryHashKey {
			return reader.skip(1)
		}
		if found {
			return fmt.Errorf("%w: a transaction body with two auxiliary data hashes", errMalformed)
		}
		found = true

		var err error
		hash, err = reader.byteString()

		return err
	})
	if err != nil {
		return nil, err
	}

	return hash, nil
}

// joinChunks returns the bytes that value carries, where value is the CBOR of a record's chunk array.
func joinChunks(value []byte) ([]byte, error) {
	reader := cborReader{rest: value}
	head, err := reader.head()
	if err != nil {
		return nil, err
	}
	if head.major != majorArray || head.indefinite {
		return nil, fmt.Errorf("%w: a record that is not an array with a stated length", errMalformed)
	}

	var record []byte
	for range head.value {
		chunk, err := reader.byteString()
		if err != nil {
			return nil, err
		}
		if len(chunk) > chunkSize {
			return nil, errChunkTooLong
		}
		record = append(record, chunk...)
	}
	if len(reader.rest) != 0 {
		return nil, fmt.Errorf("%w: bytes after the record", errMalformed)
	}

	return record, nil
}

// metadataValue returns the CBOR value under MetadataLabel in auxiliary, a transaction's auxiliary data.
// The form of auxiliary data is told from its first item alone, and never from the keys of a map.
func metadataValue(auxiliary []byte) ([]byte, error) {
	var value []byte
	found := false

	reader := cborReader{rest: auxiliary}
	metadata := func() error {
		return reader.uintMap(func(label uint64) error {
			if label != MetadataLabel {
				return reader.skip(1)
			}
			if found {
				return fmt.Errorf("%w: metadata with two records", errMalformed)
			}
			found = true

			var err error
			value, err = reader.item()

			return err
		})
	}

	first, err := (&cborReader{rest: auxiliary}).head()
	if err != nil {
		return nil, err
	}
	switch {
	case first.major == majorMap:
		err = metadata()
	case first.major == majorArray:
		// The metadata, then the scripts.
		err = reader.array(2, func() error {
			if err := metadata(); err != nil {
				return err
			}

			return reader.skip(1)
		})
	case first.major == majorTag && first.value == auxiliaryTag:
		_, _ = reader.head()
		keyed := false
		err = reader.uintMap(func(key uint64) error {
			if key != auxiliaryMetadataKey {
				return reader.skip(1)
			}
			if keyed {
				return fmt.Errorf("%w: auxiliary data with its metadata twice", errMalformed)
			}
			keyed = true

			return metadata()
		})
	default:
		err = fmt.Errorf("%w: auxiliary data in no form the ledger defines", errMalformed)
	}
	if err != nil {
		return nil, err
	}
	if len(reader.rest) != 0 {
		return nil, fmt.Errorf("%w: bytes after the auxiliary data", errMalformed)
	}
	if !found {
		return nil, errNoRecord
	}

	return value, nil
}

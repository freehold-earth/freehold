package anchor

import "errors"

var (
	// ErrInclusion is returned when an anchor's place on chain cannot be stated in a proof.
	ErrInclusion = errors.New("not the place of this batch's anchor")

	// ErrLocked is returned when another Store holds a directory of batches.
	ErrLocked = errors.New("the batches are in use by another run")

	// ErrNoReceipt is returned when a batch is asked for a receipt it does not hold.
	ErrNoReceipt = errors.New("batch holds no such receipt")

	// ErrProof is returned when a proof does not show that a receipt is under an anchor.
	ErrProof = errors.New("proof is not valid for the receipt")

	// ErrRandom is returned when the source of random bytes fails or runs out.
	ErrRandom = errors.New("random source failed")

	// ErrSaved is returned when a directory does not hold a batch as Batch.Save writes one.
	ErrSaved = errors.New("not a saved batch")

	// ErrShared is returned when an account other than the caller's can change a directory of batches.
	ErrShared = errors.New("others can change the batches")

	// ErrSigned is returned when a receipt is not valid, or lacks its signed bytes or signature.
	ErrSigned = errors.New("receipt is not valid or not complete")

	// ErrTooMany is returned when there are more receipts than one batch holds.
	ErrTooMany = errors.New("too many receipts for one batch")

	// errChunkTooLong means a byte string of a record's chunk array is longer than the ledger accepts.
	errChunkTooLong = errors.New("a chunk of the record is longer than 64 bytes")

	// errMalformed means bytes are not CBOR, or not the CBOR of what they should be.
	errMalformed = errors.New("not well-formed")

	// errNoRecord means a transaction's metadata holds nothing under MetadataLabel.
	errNoRecord = errors.New("transaction carries no record")

	// errUnbound means a transaction's body does not commit to the metadata beside it.
	errUnbound = errors.New("transaction does not commit to its metadata")
)

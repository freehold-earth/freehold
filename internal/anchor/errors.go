package anchor

import "errors"

var (
	// ErrRandom is returned when the source of random bytes fails or runs out.
	ErrRandom = errors.New("random source failed")

	// ErrSigned is returned when a receipt's signed bytes or its signature is empty.
	ErrSigned = errors.New("receipt has no signed bytes or no signature")

	// ErrTooMany is returned when there are more receipts than one batch holds.
	ErrTooMany = errors.New("too many receipts for one batch")
)

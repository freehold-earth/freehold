package anchor

import "errors"

// ErrSigned is returned when a receipt's signed bytes or its signature is empty.
var ErrSigned = errors.New("receipt has no signed bytes or no signature")

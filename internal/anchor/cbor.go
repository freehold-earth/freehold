package anchor

import (
	"encoding/binary"
	"fmt"
	"math"
)

// A major type is the top three bits of the first byte of a CBOR item (RFC 8949, section 3.1).
const (
	// majorUnsigned is an unsigned integer.
	majorUnsigned = 0

	// majorNegative is a negative integer.
	majorNegative = 1

	// majorBytes is a byte string.
	majorBytes = 2

	// majorText is a text string.
	majorText = 3

	// majorArray is an array.
	majorArray = 4

	// majorMap is a map.
	majorMap = 5

	// majorTag is a tag, which is followed by the item it applies to.
	majorTag = 6

	// majorSimple is a simple value, a floating-point number or a break.
	majorSimple = 7
)

// The low five bits of the first byte say where the value is, when it does not fit in them (RFC 8949, section 3).
const (
	// infoOneByte means the value is the next byte.
	infoOneByte = 24

	// infoTwoBytes means the value is the next two bytes.
	infoTwoBytes = 25

	// infoFourBytes means the value is the next four bytes.
	infoFourBytes = 26

	// infoEightBytes means the value is the next eight bytes.
	infoEightBytes = 27

	// infoIndefinite means the item has no stated length and ends at a break.
	infoIndefinite = 31

	// infoMask selects the low five bits of the first byte.
	infoMask = 0x1f
)

const (
	// breakByte ends an indefinite-length item.
	breakByte = 0xff

	// maxDepth is the deepest nesting the reader follows, so that hostile bytes cannot exhaust the stack.
	// A Cardano transaction nests far less.
	maxDepth = 64

	// minTwoByteSimple is the least simple value that CBOR lets two bytes state (RFC 8949, section 3.3).
	minTwoByteSimple = 32

	// nullByte is the CBOR null.
	nullByte = 0xf6
)

// cborHead is the first bytes of a CBOR item.
type cborHead struct {
	// indefinite is true for a string, array or map with no stated length, and for the break that ends one.
	indefinite bool

	// major is the item's major type.
	major byte

	// value is the item's value or length, and zero when indefinite.
	value uint64
}

// cborReader reads CBOR items from the front of rest.
// It reads any well-formed CBOR, in canonical form or not.
type cborReader struct {
	rest []byte
}

// appendBytes appends value as a CBOR byte string.
func appendBytes(out []byte, value []byte) []byte {
	return append(appendHead(out, majorBytes, uint64(len(value))), value...)
}

// appendHead appends the first bytes of a CBOR item of type major whose value or length is value, in the shortest form.
func appendHead(out []byte, major byte, value uint64) []byte {
	first := major << 5
	switch {
	case value < infoOneByte:
		return append(out, first|byte(value))
	case value <= math.MaxUint8:
		return append(out, first|infoOneByte, byte(value))
	case value <= math.MaxUint16:
		return binary.BigEndian.AppendUint16(append(out, first|infoTwoBytes), uint16(value))
	case value <= math.MaxUint32:
		return binary.BigEndian.AppendUint32(append(out, first|infoFourBytes), uint32(value))
	default:
		return binary.BigEndian.AppendUint64(append(out, first|infoEightBytes), value)
	}
}

// appendText appends value as a CBOR text string.
func appendText(out []byte, value string) []byte {
	return append(appendHead(out, majorText, uint64(len(value))), value...)
}

// array reads an array of exactly length items, with a stated length or without one.
// It calls items once, and items must read the length items.
func (r *cborReader) array(length uint64, items func() error) error {
	head, err := r.head()
	if err != nil {
		return err
	}
	wrong := fmt.Errorf("%w: not an array of %d", errMalformed, length)
	if head.major != majorArray || (!head.indefinite && head.value != length) {
		return wrong
	}
	if err := items(); err != nil {
		return err
	}
	if head.indefinite && !r.atBreak() {
		return wrong
	}

	return nil
}

// atBreak reads the break that ends an indefinite-length item, when the next byte is one.
func (r *cborReader) atBreak() bool {
	if len(r.rest) == 0 || r.rest[0] != breakByte {
		return false
	}
	r.rest = r.rest[1:]

	return true
}

// byteString reads a byte string with a stated length and returns its bytes.
func (r *cborReader) byteString() ([]byte, error) {
	head, err := r.head()
	if err != nil {
		return nil, err
	}
	if head.major != majorBytes || head.indefinite {
		return nil, fmt.Errorf("%w: not a byte string with a stated length", errMalformed)
	}

	return r.take(head.value)
}

// head reads the first bytes of the next item.
func (r *cborReader) head() (cborHead, error) {
	first, err := r.take(1)
	if err != nil {
		return cborHead{}, err
	}

	head := cborHead{major: first[0] >> 5}
	info := first[0] & infoMask
	switch {
	case info < infoOneByte:
		head.value = uint64(info)
	case info <= infoEightBytes:
		following, err := r.take(1 << (info - infoOneByte))
		if err != nil {
			return cborHead{}, err
		}
		for _, b := range following {
			head.value = head.value<<8 | uint64(b)
		}
		if head.major == majorSimple && info == infoOneByte && head.value < minTwoByteSimple {
			return cborHead{}, fmt.Errorf("%w: a simple value below %d in two bytes", errMalformed, minTwoByteSimple)
		}
	case info == infoIndefinite && head.major != majorUnsigned && head.major != majorNegative && head.major != majorTag:
		head.indefinite = true
	default:
		return cborHead{}, fmt.Errorf("%w: a first byte that CBOR does not define", errMalformed)
	}

	return head, nil
}

// item reads one whole item and returns its bytes.
func (r *cborReader) item() ([]byte, error) {
	before := r.rest
	if err := r.skip(0); err != nil {
		return nil, err
	}

	return before[:len(before)-len(r.rest)], nil
}

// skip reads one whole item of any type, where depth is the number of items it is nested in.
func (r *cborReader) skip(depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%w: nested more than %d deep", errMalformed, maxDepth)
	}

	head, err := r.head()
	if err != nil {
		return err
	}

	switch head.major {
	case majorBytes, majorText:
		if !head.indefinite {
			_, err := r.take(head.value)
			return err
		}
		// An indefinite-length string is a run of strings of the same type, each with a stated length.
		for !r.atBreak() {
			chunk, err := r.head()
			if err != nil {
				return err
			}
			if chunk.major != head.major || chunk.indefinite {
				return fmt.Errorf("%w: a part of a string that is not a string with a stated length", errMalformed)
			}
			if _, err := r.take(chunk.value); err != nil {
				return err
			}
		}

		return nil
	case majorArray, majorMap:
		perEntry := 1
		if head.major == majorMap {
			perEntry = 2
		}
		// Each item takes at least one byte, so a false length ends at the end of the bytes.
		for entry := uint64(0); head.indefinite || entry < head.value; entry++ {
			if head.indefinite && r.atBreak() {
				return nil
			}
			for range perEntry {
				if err := r.skip(depth + 1); err != nil {
					return err
				}
			}
		}

		return nil
	case majorTag:
		return r.skip(depth + 1)
	case majorSimple:
		if head.indefinite {
			return fmt.Errorf("%w: a break outside an indefinite-length item", errMalformed)
		}
	}

	return nil
}

// take reads the next length bytes.
func (r *cborReader) take(length uint64) ([]byte, error) {
	if length > uint64(len(r.rest)) {
		return nil, fmt.Errorf("%w: ends before an item does", errMalformed)
	}
	taken := r.rest[:length]
	r.rest = r.rest[length:]

	return taken, nil
}

// uintMap reads a map whose keys are unsigned integers.
// It calls visit with each key, and visit must read that key's value.
func (r *cborReader) uintMap(visit func(key uint64) error) error {
	head, err := r.head()
	if err != nil {
		return err
	}
	if head.major != majorMap {
		return fmt.Errorf("%w: not a map", errMalformed)
	}

	for entry := uint64(0); head.indefinite || entry < head.value; entry++ {
		if head.indefinite && r.atBreak() {
			return nil
		}

		key, err := r.head()
		if err != nil {
			return err
		}
		if key.major != majorUnsigned {
			return fmt.Errorf("%w: a map key that is not an unsigned integer", errMalformed)
		}
		if err := visit(key.value); err != nil {
			return err
		}
	}

	return nil
}

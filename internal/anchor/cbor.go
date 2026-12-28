package anchor

import (
	"encoding/binary"
	"math"
)

// A major type is the top three bits of the first byte of a CBOR item (RFC 8949, section 3.1).
const (
	// majorUnsigned is an unsigned integer.
	majorUnsigned = 0

	// majorBytes is a byte string.
	majorBytes = 2

	// majorText is a text string.
	majorText = 3

	// majorArray is an array.
	majorArray = 4

	// majorMap is a map.
	majorMap = 5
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
)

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

// appendBytes appends value as a CBOR byte string.
func appendBytes(out []byte, value []byte) []byte {
	return append(appendHead(out, majorBytes, uint64(len(value))), value...)
}

// appendText appends value as a CBOR text string.
func appendText(out []byte, value string) []byte {
	return append(appendHead(out, majorText, uint64(len(value))), value...)
}

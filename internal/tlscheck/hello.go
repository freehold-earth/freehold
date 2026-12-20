package tlscheck

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// The two ways a listener answers a ClientHello.
const (
	// answerAccepted means the listener went on with the handshake.
	answerAccepted answer = iota + 1

	// answerRefused means the listener declined what the client offered.
	answerRefused
)

// Values of the TLS record and handshake layers (RFC 8446).
const (
	alertHandshakeFailure     = 40
	alertInsufficientSecurity = 71
	alertProtocolVersion      = 70

	extensionKeyShare            = 51
	extensionPointFormats        = 11
	extensionServerName          = 0
	extensionSignatureAlgorithms = 13
	extensionSupportedGroups     = 10
	extensionSupportedVersions   = 43

	handshakeClientHello = 1
	handshakeServerHello = 2

	recordAlert     = 21
	recordHandshake = 22

	versionTLS12 = 0x0303
	versionTLS13 = 0x0304
)

// signatureAlgorithms lists every signature scheme a listener's certificate could use.
var signatureAlgorithms = []uint16{
	0x0201, 0x0203, 0x0401, 0x0403, 0x0501, 0x0503, 0x0601, 0x0603,
	0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b,
}

// answer is how a listener answered a ClientHello.
type answer int

// between returns every value from first to last.
func between(first uint16, last uint16) []uint16 {
	values := make([]uint16, 0, last-first+1)
	for v := first; ; v++ {
		values = append(values, v)
		if v == last {
			return values
		}
	}
}

// clientHello returns the record that carries a ClientHello with the cipher suites and extensions.
func clientHello(suites []uint16, extensions []byte) []byte {
	random := make([]byte, 64)
	// rand.Read never returns an error.
	_, _ = rand.Read(random)

	body := binary.BigEndian.AppendUint16(nil, versionTLS12)
	body = append(body, random[:32]...)
	body = append(body, prefixed8(random[32:])...)
	body = append(body, prefixed16(numbers(suites))...)
	body = append(body, 1, 0) // The one compression method is none.
	body = append(body, prefixed16(extensions)...)

	message := []byte{handshakeClientHello, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	message = append(message, body...)

	record := []byte{recordHandshake, 0x03, 0x01}

	return append(record, prefixed16(message)...)
}

// extension returns one extension of a ClientHello.
func extension(kind uint16, body []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, kind), prefixed16(body)...)
}

// numbers returns the values as consecutive 16-bit numbers.
func numbers(values []uint16) []byte {
	out := make([]byte, 0, 2*len(values))
	for _, v := range values {
		out = binary.BigEndian.AppendUint16(out, v)
	}

	return out
}

// oldVersionHello returns a ClientHello that speaks TLS 1.2 only.
// It offers every cipher suite and group a listener could accept at that version.
func oldVersionHello(host string) []byte {
	// The ranges hold every TLS 1.2 suite that IANA has assigned, and no signaling value
	// that would make a listener refuse for another reason.
	suites := between(0x0001, 0x00c5)
	suites = append(suites, between(0xc001, 0xc0b5)...)
	suites = append(suites, between(0xcca8, 0xccae)...)
	suites = append(suites, between(0xd001, 0xd005)...)

	extensions := serverName(host)
	extensions = append(extensions, extension(extensionSupportedGroups, prefixed16(numbers(unpairedGroups())))...)
	extensions = append(extensions, extension(extensionPointFormats, []byte{1, 0})...)
	extensions = append(
		extensions,
		extension(extensionSignatureAlgorithms, prefixed16(numbers(signatureAlgorithms)))...)

	return clientHello(suites, extensions)
}

// prefixed8 returns body after its length in one byte.
func prefixed8(body []byte) []byte {
	return append([]byte{byte(len(body))}, body...)
}

// prefixed16 returns body after its length in two bytes.
func prefixed16(body []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(body))), body...) //nolint:gosec // Every body is short.
}

// readAnswer reads the first record a listener sends after a ClientHello.
// A listener that closes the connection without a record has refused,
// since some listeners decline without an alert.
// Anything else that is not a ServerHello or a refusing alert is an error.
func readAnswer(r io.Reader) (answer, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(r, header); err != nil {
		if errors.Is(err, io.EOF) {
			return answerRefused, nil
		}

		return 0, err
	}

	body := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, fmt.Errorf("reading the listener's answer: %w", err)
	}

	switch {
	case header[0] == recordHandshake && len(body) > 0 && body[0] == handshakeServerHello:
		return answerAccepted, nil
	case header[0] == recordAlert && len(body) == 2:
		switch body[1] {
		case alertHandshakeFailure, alertInsufficientSecurity, alertProtocolVersion:
			return answerRefused, nil
		default:
			return 0, fmt.Errorf("the listener sent TLS alert %d", body[1])
		}
	default:
		return 0, fmt.Errorf("the listener sent a record of type %d that is not an answer", header[0])
	}
}

// serverName returns the extension that names host, or nothing when host is an IP address.
func serverName(host string) []byte {
	if net.ParseIP(host) != nil {
		return nil
	}

	name := append([]byte{0}, prefixed16([]byte(host))...)

	return extension(extensionServerName, prefixed16(name))
}

// unpairedGroups returns every key exchange group that IANA has assigned and that is not
// a pair of a classical exchange with ML-KEM.
func unpairedGroups() []uint16 {
	groups := between(1, 41)                            // Elliptic curves, X25519 and X448 among them.
	groups = append(groups, between(0x0100, 0x0104)...) // Finite-field groups.
	return append(groups, between(0x0200, 0x0202)...)   // ML-KEM alone.
}

// unpairedHello returns a TLS 1.3 ClientHello that offers every group of unpairedGroups.
// It sends no key share, so a listener that accepts any of the groups answers by asking for one.
func unpairedHello(host string) []byte {
	extensions := serverName(host)
	extensions = append(
		extensions,
		extension(extensionSupportedVersions, prefixed8(numbers([]uint16{versionTLS13})))...)
	extensions = append(extensions, extension(extensionSupportedGroups, prefixed16(numbers(unpairedGroups())))...)
	extensions = append(
		extensions,
		extension(extensionSignatureAlgorithms, prefixed16(numbers(signatureAlgorithms)))...)
	extensions = append(extensions, extension(extensionKeyShare, prefixed16(nil))...)

	return clientHello(between(0x1301, 0x1305), extensions)
}

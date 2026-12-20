// Package tlscheck checks from outside that a TLS listener requires a paired key exchange.
//
// A paired key exchange combines a classical exchange with ML-KEM,
// so a recorded session stays private if either half is later broken.
package tlscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"time"
)

// Strongest is the key exchange a listener must choose for a client that offers every paired one.
const Strongest = tls.SecP384r1MLKEM1024

// probeTimeout is the time allowed for one handshake.
const probeTimeout = 5 * time.Second

// The TLS alerts with which a listener refuses a client for what it offers.
const (
	alertHandshakeFailure     = 40
	alertProtocolVersion      = 70
	alertInsufficientSecurity = 71
)

var (
	// ErrClassicalAccepted means the listener completed a handshake with a classical-only key exchange.
	ErrClassicalAccepted = errors.New("a classical-only key exchange was accepted")

	// ErrUndetermined means a handshake that should be refused failed for another reason,
	// so the check shows nothing about the listener.
	ErrUndetermined = errors.New("the listener did not answer with a refusal")

	// ErrOldVersionAccepted means the listener completed a handshake below TLS 1.3.
	ErrOldVersionAccepted = errors.New("a TLS version earlier than 1.3 was accepted")

	// ErrWeakerChosen means the listener did not choose Strongest for a client that offered it.
	ErrWeakerChosen = errors.New("the strongest paired key exchange was not chosen")
)

// Check connects to the listener at address three times and reports the first rule it breaks.
// The listener must choose Strongest when it is offered, must refuse a client that speaks
// only TLS 1.2, and must refuse a client that offers only classical key exchanges.
// Only the listener's own answer counts as a refusal: a TLS alert, or closing the connection.
// A nil roots means the system's certificate authorities.
func Check(ctx context.Context, address string, roots *x509.CertPool) error {
	paired := &tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519MLKEM768,
		},
	}
	chosen, err := handshake(ctx, address, paired)
	if err != nil {
		return fmt.Errorf("connecting with a paired key exchange: %w", err)
	}
	if chosen != Strongest {
		return fmt.Errorf("%w: got %s", ErrWeakerChosen, chosen)
	}

	old := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	if _, err := handshake(ctx, address, old); err == nil {
		return ErrOldVersionAccepted
	} else if !refused(err) {
		return fmt.Errorf("%w to a client that speaks only TLS 1.2: %w", ErrUndetermined, err)
	}

	classical := &tls.Config{
		RootCAs:          roots,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
	}
	if _, err := handshake(ctx, address, classical); err == nil {
		return ErrClassicalAccepted
	} else if !refused(err) {
		return fmt.Errorf("%w to a client that offers only classical key exchanges: %w", ErrUndetermined, err)
	}

	return nil
}

// refused reports whether err is the listener's own refusal of what the client offered.
// A refusal is one of the TLS alerts for it, or the listener closing the connection in reply,
// which is how a listener that sends no alert declines.
// A timeout, a reset or any other failure is not a refusal.
func refused(err error) bool {
	if errors.Is(err, io.EOF) {
		return true
	}

	var remote *net.OpError
	if !errors.As(err, &remote) || remote.Op != "remote error" {
		return false
	}

	// crypto/tls reports an alert from the peer as a value of an unexported type whose kind is uint8.
	alert := reflect.ValueOf(remote.Err)
	if alert.Kind() != reflect.Uint8 {
		return false
	}

	switch alert.Uint() {
	case alertHandshakeFailure, alertProtocolVersion, alertInsufficientSecurity:
		return true
	default:
		return false
	}
}

// handshake completes a TLS handshake with the listener at address and returns the key exchange used.
func handshake(ctx context.Context, address string, config *tls.Config) (tls.CurveID, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return 0, fmt.Errorf("reading the address: %w", err)
	}
	config.ServerName = host

	dialer := tls.Dialer{Config: config}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()

	// A tls.Dialer returns a *tls.Conn.
	state := conn.(*tls.Conn).ConnectionState() //nolint:forcetypeassert // See the comment above.

	return state.CurveID, nil
}

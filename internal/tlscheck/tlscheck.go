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
	"net"
	"time"
)

// Strongest is the key exchange a listener must choose for a client that offers every paired one.
const Strongest = tls.SecP384r1MLKEM1024

// probeTimeout is the time allowed for one connection.
const probeTimeout = 5 * time.Second

var (
	// ErrOldVersionAccepted means the listener went on with a handshake below TLS 1.3.
	ErrOldVersionAccepted = errors.New("a TLS version earlier than 1.3 was accepted")

	// ErrUndetermined means a connection that should be refused ended in a way that shows nothing
	// about the listener.
	ErrUndetermined = errors.New("the listener did not answer with a refusal")

	// ErrUnpairedAccepted means the listener went on with a handshake for a client that offered
	// no paired key exchange.
	ErrUnpairedAccepted = errors.New("a key exchange that is not paired was accepted")

	// ErrWeakerChosen means the listener did not choose Strongest for a client that offered it.
	ErrWeakerChosen = errors.New("the strongest paired key exchange was not chosen")
)

// Check connects to the listener at address four times and reports the first rule it breaks.
// The listener must choose Strongest when it is offered, must refuse a client that speaks
// only TLS 1.2, and must refuse a TLS 1.3 client that offers no paired key exchange.
// The last connection confirms that the listener still answers, so that a listener
// that stopped part way is not read as one that refused.
// A nil roots means the system's certificate authorities.
//
// NOTE: A refusal is a TLS alert or a closed connection, and neither is authenticated.
// The check shows what the listener's settings are, not that nothing on the path interfered.
func Check(ctx context.Context, address string, roots *x509.CertPool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("reading the address: %w", err)
	}

	if err := chooses(ctx, address, roots); err != nil {
		return err
	}

	got, err := probe(ctx, address, oldVersionHello(host))
	if err != nil {
		return fmt.Errorf("%w to a client that speaks only TLS 1.2: %w", ErrUndetermined, err)
	}
	if got == answerAccepted {
		return ErrOldVersionAccepted
	}

	got, err = probe(ctx, address, unpairedHello(host))
	if err != nil {
		return fmt.Errorf("%w to a client that offers no paired key exchange: %w", ErrUndetermined, err)
	}
	if got == answerAccepted {
		return ErrUnpairedAccepted
	}

	if err := chooses(ctx, address, roots); err != nil {
		return fmt.Errorf("%w: it stopped answering: %w", ErrUndetermined, err)
	}

	return nil
}

// chooses completes a handshake that offers every paired key exchange and checks that the listener,
// whose certificate must be valid for roots, chose Strongest.
func chooses(ctx context.Context, address string, roots *x509.CertPool) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	dialer := tls.Dialer{Config: &tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519MLKEM768,
		},
	}}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("connecting with a paired key exchange: %w", err)
	}
	defer func() { _ = conn.Close() }()

	// A tls.Dialer returns a *tls.Conn.
	chosen := conn.(*tls.Conn).ConnectionState().CurveID //nolint:forcetypeassert // See the comment above.
	if chosen != Strongest {
		return fmt.Errorf("%w: got %s", ErrWeakerChosen, chosen)
	}

	return nil
}

// probe sends hello to the listener at address and returns how the listener answered it.
func probe(ctx context.Context, address string, hello []byte) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return 0, err
		}
	}
	if _, err := conn.Write(hello); err != nil {
		return 0, err
	}

	return readAnswer(conn)
}

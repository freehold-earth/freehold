// Command tlscheck checks that each TLS listener it is given requires a paired key exchange.
//
// Usage:
//
//	tlscheck [-ca file] host:port...
//
// It exits with status 1 when a listener breaks a rule or cannot be reached.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/freehold-earth/freehold/internal/tlscheck"
)

// timeout is the time allowed for the checks of one listener.
const timeout = 15 * time.Second

func main() {
	caFile := flag.String("ca", "", "a PEM file of certificate authorities to trust in place of the system's")
	flag.Parse()

	if err := run(*caFile, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "tlscheck:", err)
		os.Exit(1)
	}
}

// run checks each listener and returns an error that names every one that failed.
func run(caFile string, addresses []string) error {
	if len(addresses) == 0 {
		return errors.New("no listener given: usage: tlscheck [-ca file] host:port")
	}

	var roots *x509.CertPool
	if caFile != "" {
		pem, err := os.ReadFile(caFile) //nolint:gosec // The operator of the check names the file.
		if err != nil {
			return fmt.Errorf("reading the certificate authorities: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return fmt.Errorf("no certificate in '%s'", caFile)
		}
	}

	var failed []error
	for _, address := range addresses {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		err := tlscheck.Check(ctx, address, roots)
		cancel()
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", address, err))

			continue
		}
		fmt.Printf("%s: chose %s, and refused TLS 1.2 and every unpaired key exchange\n", address, tlscheck.Strongest)
	}

	return errors.Join(failed...)
}

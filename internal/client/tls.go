package client

import (
	"crypto/tls"
	"net/http"
)

// TLSConfig returns the TLS settings a Session connects with.
// They allow TLS 1.3 only, with a key exchange that pairs a classical exchange with ML-KEM,
// so that a recorded session stays private if either half is later broken.
func TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519MLKEM768,
		},
	}
}

// pairedTransport returns a copy of http.DefaultTransport that connects with TLSConfig.
func pairedTransport() http.RoundTripper {
	// http.DefaultTransport is an *http.Transport unless a program replaces it.
	standard, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{TLSClientConfig: TLSConfig()}
	}

	transport := standard.Clone()
	transport.TLSClientConfig = TLSConfig()

	return transport
}

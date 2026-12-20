package client

import (
	"crypto/tls"
	"net"
	"net/http"
	"time"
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

// pairedTransport returns a transport that connects with TLSConfig.
// It takes nothing from http.DefaultTransport, so a program that changes that transport
// cannot change how a Session connects.
func pairedTransport() http.RoundTripper {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}

	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       TLSConfig(),
	}
}

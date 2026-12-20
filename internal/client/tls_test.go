package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// testTLSServer starts a TLS server that is changed by configure before it starts.
func testTLSServer(t *testing.T, configure func(*tls.Config)) *httptest.Server {
	t.Helper()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	configure(server.TLS)
	server.StartTLS()
	t.Cleanup(server.Close)

	return server
}

// testTrusting returns a client with the TLS settings of a Session that trusts the certificate of server.
func testTrusting(t *testing.T, server *httptest.Server) *http.Client {
	t.Helper()

	config := TLSConfig()
	config.RootCAs = x509.NewCertPool()
	config.RootCAs.AddCert(server.Certificate())

	return &http.Client{Transport: &http.Transport{TLSClientConfig: config}}
}

func TestTLSConfig(t *testing.T) {
	paired := []tls.CurveID{tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}

	t.Run("a server that offers a paired key exchange", func(t *testing.T) {
		for _, group := range paired {
			server := testTLSServer(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{group} })

			response, err := testTrusting(t, server).Get(server.URL)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			require.Equal(t, group, response.TLS.CurveID)
			require.Equal(t, uint16(tls.VersionTLS13), response.TLS.Version)
		}
	})

	t.Run("a server that offers only a classical key exchange", func(t *testing.T) {
		for _, group := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384} {
			server := testTLSServer(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{group} })

			_, err := testTrusting(t, server).Get(server.URL) //nolint:bodyclose // There is no response.
			require.Error(t, err)
		}
	})

	t.Run("a server that speaks only TLS 1.2", func(t *testing.T) {
		server := testTLSServer(t, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })

		_, err := testTrusting(t, server).Get(server.URL) //nolint:bodyclose // There is no response.
		require.Error(t, err)
	})
}

// TestConnect_NoHTTPClient shows that a Session with no HTTPClient connects with TLSConfig.
// The certificate of neither server is trusted, so a server that passes the key exchange fails on its certificate.
func TestConnect_NoHTTPClient(t *testing.T) {
	operator := testServe(t)
	var unknown x509.UnknownAuthorityError

	paired := testTLSServer(t, func(*tls.Config) {})
	config, _ := testConfig(t, operator)
	config.Endpoint = paired.URL
	_, err := Connect(t.Context(), config)
	require.ErrorAs(t, err, &unknown)

	classical := testTLSServer(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} })
	config.Endpoint = classical.URL
	_, err = Connect(t.Context(), config)
	require.Error(t, err)
	require.NotErrorAs(t, err, &unknown)
}

// TestConnect_NoHTTPClient_TheDefaultTransport shows that a Session takes nothing from http.DefaultTransport.
func TestConnect_NoHTTPClient_TheDefaultTransport(t *testing.T) {
	operator := testServe(t)
	classical := testTLSServer(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} })

	var dialed atomic.Int32
	standard := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = standard })
	http.DefaultTransport = &http.Transport{
		DialTLSContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			dialed.Add(1)
			dialer := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // The test's own server.

			return dialer.DialContext(ctx, network, address)
		},
	}

	config, _ := testConfig(t, operator)
	config.Endpoint = classical.URL
	_, err := Connect(t.Context(), config)
	require.Error(t, err)
	require.Zero(t, dialed.Load(), "the session connected with the default transport")
}

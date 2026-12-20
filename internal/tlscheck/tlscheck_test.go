package tlscheck

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// testFailing is a reader that fails.
type testFailing struct{}

// testClosing is a listener that reads from each connection it accepts and closes it, unless keep returns true.
type testClosing struct {
	net.Listener

	keep func() bool
}

// testListener starts a TLS server with the settings and returns its address and a pool that trusts it.
func testListener(t *testing.T, settings *tls.Config) (string, *x509.CertPool) {
	t.Helper()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = settings
	server.StartTLS()
	t.Cleanup(server.Close)

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	return strings.TrimPrefix(server.URL, "https://"), roots
}

// TestCheck uses listeners from crypto/tls, which choose X25519MLKEM768 over the stronger pair when
// they have both, so a listener that passes here has the strongest pair alone.
func TestCheck(t *testing.T) {
	strongest := []tls.CurveID{Strongest}

	tests := map[string]struct {
		settings *tls.Config
		want     error
	}{
		"a listener that requires the strongest paired key exchange": {
			settings: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: strongest},
		},
		"a listener that also accepts TLS 1.2": {
			settings: &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: append(strongest, tls.X25519)},
			want:     ErrOldVersionAccepted,
		},
		"a listener that also accepts TLS 1.2 with a suite that few clients offer": {
			settings: &tls.Config{
				MinVersion:       tls.VersionTLS12,
				CurvePreferences: strongest,
				CipherSuites:     []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
			},
			want: ErrOldVersionAccepted,
		},
		"a listener that also accepts a classical key exchange": {
			settings: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: append(strongest, tls.CurveP521)},
			want:     ErrUnpairedAccepted,
		},
		"a listener that chooses a weaker paired key exchange": {
			settings: &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: append(strongest, tls.X25519MLKEM768),
			},
			want: ErrWeakerChosen,
		},
		"a listener without the strongest paired key exchange": {
			settings: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}},
			want:     ErrWeakerChosen,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			address, roots := testListener(t, tc.settings)

			err := Check(t.Context(), address, roots)
			if tc.want == nil {
				require.NoError(t, err)

				return
			}
			require.ErrorIs(t, err, tc.want)
		})
	}
}

func TestCheck_NoListener(t *testing.T) {
	address, roots := testListener(t, &tls.Config{MinVersion: tls.VersionTLS13})
	require.Error(t, Check(t.Context(), "127.0.0.1:1", roots))
	require.Error(t, Check(t.Context(), address, x509.NewCertPool()), "an untrusted certificate")
	require.Error(t, Check(t.Context(), "no-port", roots))
}

// TestCheck_StoppedAnswering uses a listener that closes every connection after the first.
func TestCheck_StoppedAnswering(t *testing.T) {
	first := true
	settings := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{Strongest}}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = settings
	inner := server.Listener
	server.Listener = testClosing{Listener: inner, keep: func() bool {
		kept := first
		first = false

		return kept
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	err := Check(t.Context(), strings.TrimPrefix(server.URL, "https://"), roots)
	require.ErrorIs(t, err, ErrUndetermined)
}

func TestReadAnswer(t *testing.T) {
	tests := map[string]struct {
		sent    []byte
		want    answer
		wantErr bool
	}{
		"a closed connection":           {sent: nil, want: answerRefused},
		"a ServerHello":                 {sent: []byte{22, 3, 3, 0, 2, 2, 0}, want: answerAccepted},
		"an alert for the key exchange": {sent: []byte{21, 3, 3, 0, 2, 2, 40}, want: answerRefused},
		"an alert for the version":      {sent: []byte{21, 3, 3, 0, 2, 2, 70}, want: answerRefused},
		"an alert for another failure":  {sent: []byte{21, 3, 3, 0, 2, 2, 80}, wantErr: true},
		"a record that is cut short":    {sent: []byte{22, 3, 3, 0, 9, 2}, wantErr: true},
		"a header that is cut short":    {sent: []byte{22, 3}, wantErr: true},
		"another record":                {sent: []byte{23, 3, 3, 0, 1, 0}, wantErr: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := readAnswer(bytes.NewReader(tc.sent))
			if tc.wantErr {
				require.Error(t, err)

				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestReadAnswer_AFailedRead(t *testing.T) {
	_, err := readAnswer(testFailing{})
	require.Error(t, err)
}

// Accept returns the next connection, read from and closed unless keep returns true.
func (l testClosing) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil && !l.keep() {
		// Reading the hello first makes the close an orderly one, not a reset.
		_, _ = conn.Read(make([]byte, 1<<14))
		_ = conn.Close()
	}

	return conn, err
}

// Read fails.
func (testFailing) Read([]byte) (int, error) { return 0, io.ErrClosedPipe }

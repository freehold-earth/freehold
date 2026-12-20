package tlscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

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
		"a listener that also accepts a classical key exchange": {
			settings: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: append(strongest, tls.X25519)},
			want:     ErrClassicalAccepted,
		},
		"a listener that also accepts TLS 1.2": {
			settings: &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: append(strongest, tls.X25519)},
			want:     ErrOldVersionAccepted,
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

// TestCheck_Undetermined uses a listener that fails a TLS 1.2 client with an alert that is not a refusal.
func TestCheck_Undetermined(t *testing.T) {
	settings := &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{Strongest, tls.X25519}}
	settings.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if len(hello.SupportedVersions) == 1 && hello.SupportedVersions[0] == tls.VersionTLS12 {
			return nil, errors.New("broken")
		}

		return nil, nil //nolint:nilnil // A nil configuration means the listener's own.
	}
	address, roots := testListener(t, settings)

	require.ErrorIs(t, Check(t.Context(), address, roots), ErrUndetermined)
}

func TestRefused(t *testing.T) {
	require.True(t, refused(io.EOF), "the listener closed the connection")
	require.False(t, refused(context.DeadlineExceeded))
	require.False(t, refused(&net.OpError{Op: "read", Err: syscall.ECONNRESET}))
	require.False(t, refused(&net.OpError{Op: "remote error", Err: errors.New("not an alert")}))
}

func TestCheck_NoListener(t *testing.T) {
	address, roots := testListener(t, &tls.Config{MinVersion: tls.VersionTLS13})
	require.Error(t, Check(t.Context(), "127.0.0.1:1", roots))
	require.Error(t, Check(t.Context(), address, x509.NewCertPool()), "an untrusted certificate")
	require.Error(t, Check(t.Context(), "no-port", roots))
}

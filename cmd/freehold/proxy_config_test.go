package main

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/freehold-earth/freehold/internal/spal"
)

// testTolerance is the [tolerance] table of a configuration that states every limit.
const testTolerance = `[tolerance]
custody = "federated_operator"
retention_min_seconds = 0
training = "forbidden"
aggregation = "forbidden"
resale = "forbidden"
`

func TestConfigFile_ProxySettings(t *testing.T) {
	tests := map[string]struct {
		change  func(*configFile)
		wantErr string
	}{
		"a max_body_bytes below zero": {
			change:  func(f *configFile) { f.MaxBodyBytes = -1 },
			wantErr: "the configuration is not usable: max_body_bytes is below zero",
		},
		"a retention below zero": {
			change:  func(f *configFile) { f.Tolerance.RetentionMinSeconds = -1 },
			wantErr: "the configuration is not usable: tolerance: retention_min_seconds is below zero",
		},
		"a tolerance with a value S-PAL does not have": {
			change:  func(f *configFile) { f.Tolerance.Custody = "nowhere" },
			wantErr: "the configuration is not usable: tolerance: not a value S-PAL allows: custody is 'nowhere'",
		},
		"an upstream that is not a URL": {
			change:  func(f *configFile) { f.Upstream = "://nowhere" },
			wantErr: "the configuration is not usable: upstream is not an http or https URL",
		},
		"an upstream that is not http": {
			change:  func(f *configFile) { f.Upstream = "ftp://127.0.0.1:9000" },
			wantErr: "the configuration is not usable: upstream is not an http or https URL",
		},
		"an upstream with a password": {
			change: func(f *configFile) { f.Upstream = "https://operator:secret@mcp.example" },
			wantErr: "the configuration is not usable: " +
				"upstream names a user or a password, and the proxy passes on neither",
		},
		"an upstream with no host": {
			change:  func(f *configFile) { f.Upstream = "http://" },
			wantErr: "the configuration is not usable: upstream is not an http or https URL",
		},
		"every unusable part is reported": {
			change: func(f *configFile) {
				f.Listen = ""
				f.KeyFile = ""
				f.Terms = "sometimes"
			},
			wantErr: "the configuration is not usable: listen is not set\n" +
				"key_file is not set\n" +
				"terms is 'sometimes', and must be required or optional",
		},
		"no audit_file": {
			change:  func(f *configFile) { f.AuditFile = "" },
			wantErr: "the configuration is not usable: audit_file is not set",
		},
		"no key_file": {
			change:  func(f *configFile) { f.KeyFile = "" },
			wantErr: "the configuration is not usable: key_file is not set",
		},
		"no listen": {
			change:  func(f *configFile) { f.Listen = "" },
			wantErr: "the configuration is not usable: listen is not set",
		},
		"terms that are neither required nor optional": {
			change:  func(f *configFile) { f.Terms = "sometimes" },
			wantErr: "the configuration is not usable: terms is 'sometimes', and must be required or optional",
		},
		"terms that are not set": {
			change:  func(f *configFile) { f.Terms = "" },
			wantErr: "the configuration is not usable: terms is not set, and must be required or optional",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			file := configFile{
				AuditFile: "/var/lib/freehold/audit.jsonl",
				KeyFile:   "/etc/freehold/operator.pem",
				Listen:    "127.0.0.1:8080",
				Terms:     "required",
				Tolerance: toleranceFile{
					Aggregation: spal.AggregationForbidden,
					Custody:     spal.CustodyFederatedOperator,
					Resale:      spal.ResaleForbidden,
					Training:    spal.TrainingForbidden,
				},
				Upstream: "http://127.0.0.1:9000",
			}
			tc.change(&file)

			_, err := file.proxySettings()
			require.EqualError(t, err, tc.wantErr)
		})
	}
}

func TestReadProxyFile(t *testing.T) {
	path := filepath.Join("testdata", "proxy.toml")

	file, err := readProxyFile(path)
	require.NoError(t, err)
	require.Equal(t, configFile{
		AuditFile: filepath.Join("testdata", "audit.jsonl"),
		BatchDir:  filepath.Join("testdata", "batches"),
		KeyFile:   filepath.Join("testdata", "operator.pem"),
		Listen:    "127.0.0.1:8080",
		Terms:     "required",
		Tolerance: toleranceFile{
			Aggregation: spal.AggregationForbidden,
			Custody:     spal.CustodyFederatedOperator,
			Resale:      spal.ResaleForbidden,
			Training:    spal.TrainingForbidden,
		},
		Upstream: "http://127.0.0.1:9000",
	}, file)

	settings, err := file.proxySettings()
	require.NoError(t, err)
	require.Equal(t, proxySettings{
		auditFile:     filepath.Join("testdata", "audit.jsonl"),
		keyFile:       filepath.Join("testdata", "operator.pem"),
		listen:        "127.0.0.1:8080",
		termsRequired: true,
		tolerance: spal.Tolerance{
			Custody:     spal.CustodyFederatedOperator,
			Training:    spal.TrainingForbidden,
			Aggregation: spal.AggregationForbidden,
			Resale:      spal.ResaleForbidden,
		},
		upstream: &url.URL{Scheme: "http", Host: "127.0.0.1:9000"},
	}, settings)
}

func TestReadProxyFile_Paths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "proxy.toml")
	absolute := filepath.Join(dir, "elsewhere", "operator.pem")
	content := "key_file = '" + absolute + "'\naudit_file = 'records/audit.jsonl'\nbatch_dir = 'kept'\n" + testTolerance
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	file, err := readProxyFile(path)
	require.NoError(t, err)
	require.Equal(t, absolute, file.KeyFile)
	require.Equal(t, filepath.Join(dir, "records", "audit.jsonl"), file.AuditFile)
	require.Equal(t, filepath.Join(dir, "kept"), file.BatchDir)
}

func TestReadProxyFile_Refuses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.toml")

	tests := map[string]struct {
		content string
		wantErr string
	}{
		"a key the configuration does not have": {
			content: "listen = '127.0.0.1:8080'\nupstreem = 'http://127.0.0.1:9000'\n" + testTolerance,
			wantErr: "reading the configuration at " + path + ": the configuration has no key named upstreem",
		},
		"a value S-PAL does not have": {
			content: "[tolerance]\ncustody = 'nowhere'\n",
			wantErr: "reading the configuration: toml: line 2 (last key \"tolerance.custody\"): " +
				"not a value S-PAL allows: custody is 'nowhere'",
		},
		"a value of the wrong kind": {
			content: "listen = 8080\n",
			wantErr: "reading the configuration: toml: line 1 (last key \"listen\"): " +
				"incompatible types: TOML value has type int64; destination has type string",
		},
		"every key it does not have and every limit left unstated": {
			content: "upstreem = 'http://127.0.0.1:9000'\n[tolerance]\ncustody = 'federated_operator'\n" +
				"retention_max_seconds = 5\ntraining = 'forbidden'\naggregation = 'forbidden'\n",
			wantErr: "reading the configuration at " + path + ": the configuration has no key named upstreem\n" +
				"the configuration has no key named tolerance.retention_max_seconds\n" +
				"tolerance.retention_min_seconds is not stated\n" +
				"tolerance.resale is not stated",
		},
		"no tolerance": {
			content: "listen = '127.0.0.1:8080'\n",
			wantErr: "reading the configuration at " + path + ": tolerance.custody is not stated\n" +
				"tolerance.retention_min_seconds is not stated\n" +
				"tolerance.training is not stated\n" +
				"tolerance.aggregation is not stated\n" +
				"tolerance.resale is not stated",
		},
		"not TOML": {
			content: "{\"listen\": \"127.0.0.1:8080\"}",
			wantErr: "reading the configuration: toml: line 1: expected '.' or '=', but got '{' instead",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(path, []byte(tc.content), 0o600))

			_, err := readProxyFile(path)
			require.EqualError(t, err, tc.wantErr)
		})
	}

	t.Run("a file that is not there", func(t *testing.T) {
		_, err := readProxyFile(filepath.Join(t.TempDir(), "proxy.toml"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

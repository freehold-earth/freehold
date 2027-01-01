package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/blake2b"

	"github.com/freehold-earth/freehold/internal/anchor"
	"github.com/freehold-earth/freehold/internal/audit"
	"github.com/freehold-earth/freehold/internal/client"
	"github.com/freehold-earth/freehold/internal/didkey"
	"github.com/freehold-earth/freehold/internal/keyfile"
	"github.com/freehold-earth/freehold/internal/receipt"
)

// testRecorder is an end-user's record that keeps nothing.
type testRecorder struct{}

// Record keeps nothing.
func (testRecorder) Record(client.Sent) error { return nil }

// RecordOutcome keeps nothing.
func (testRecorder) RecordOutcome(receipt.Label, client.Outcome) error { return nil }

func TestAuditBatchCmd(t *testing.T) {
	t.Parallel()

	config, session := testOperator(t)
	dir := filepath.Dir(config)
	call := func() receipt.Receipt {
		result, err := session.CallTool(t.Context(), "notes", &mcp.CallToolParams{Name: "echo"})
		require.NoError(t, err)

		return result.Receipt
	}

	// The first run reads the record from its start.
	first := []receipt.Receipt{call(), call(), call()}
	out, notes, err := testRun(t, "audit", "batch", "--config", config)
	require.NoError(t, err)
	require.Equal(t, "saved batch 000001 with 3 receipts\n", out)
	require.Empty(t, notes)

	// A line that is no audit line is skipped and reported.
	// A served line whose receipt is not well-formed is rejected, and so is one whose signature does not cover it.
	record, err := os.OpenFile(filepath.Join(dir, "audit.jsonl"), os.O_WRONLY|os.O_APPEND, 0)
	require.NoError(t, err)
	_, err = record.WriteString("not an audit line\n" +
		testServedLine(t, first[0], func(r *receipt.Receipt) { r.Signature = "" }) +
		testServedLine(t, first[0], func(r *receipt.Receipt) { r.RequestID = "another request" }))
	require.NoError(t, err)

	// A receipt that the record holds twice is in the batch once.
	second := []receipt.Receipt{call(), call()}
	_, err = record.WriteString(testServedLine(t, second[0], func(*receipt.Receipt) {}))
	require.NoError(t, err)
	require.NoError(t, record.Close())

	// The run saves the batch and fails, so that whatever schedules it sees that something was left out.
	out, notes, err = testRun(t, "audit", "batch", "--config", config)
	require.ErrorIs(t, err, errBatchIncomplete)
	require.Equal(t, "saved batch 000002 with 2 receipts\n", out)
	require.Equal(t, "skipped 1 line of the audit record that is not an audit line\n"+
		"rejected receipt 1 of the 5 read: not a valid receipt: "+
		"signature is not the canonical base64 of an Ed25519 signature\n"+
		"rejected receipt 2 of the 5 read: not a valid receipt: the signature does not cover the receipt\n", notes)

	// A run with nothing new to read still saves a batch, so that a quiet day leaves a batch as well.
	out, notes, err = testRun(t, "audit", "batch", "--config", config)
	require.NoError(t, err)
	require.Equal(t, "saved batch 000003 with 0 receipts\n", out)
	require.Empty(t, notes)

	// Every receipt is in exactly one batch, and its proof from that batch passes the end-user's check.
	batches := make([]*anchor.Batch, 0, 3)
	for _, name := range []string{"000001", "000002", "000003"} {
		batch, _, err := anchor.Load(filepath.Join(dir, "batches", name))
		require.NoError(t, err)
		batches = append(batches, batch)
	}
	for want, receipts := range [][]receipt.Receipt{first, second} {
		for _, made := range receipts {
			signed, err := anchor.FromReceipt(made)
			require.NoError(t, err)
			name, err := signed.Name()
			require.NoError(t, err)

			for i, batch := range batches {
				proof, err := batch.Proof(name, testInclusion(t, batch))
				if i != want {
					require.ErrorIs(t, err, anchor.ErrNoReceipt)
					continue
				}
				require.NoError(t, err)
				_, err = anchor.Check(proof, signed)
				require.NoError(t, err)
			}
		}
	}
}

func TestAuditBatchCmd_Refuses(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "proxy.toml")
	write := func(content string) {
		require.NoError(t, os.WriteFile(config, []byte(content+testTolerance), 0o600))
	}
	run := func(args ...string) error {
		cmd := newRootCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(append([]string{"audit", "batch"}, args...))

		return cmd.Execute()
	}
	record, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	require.NoError(t, err)
	require.NoError(t, record.Record(audit.Entry{Outcome: audit.OutcomeRefused}))
	require.NoError(t, record.Record(audit.Entry{Outcome: audit.OutcomeRefused}))
	require.NoError(t, record.Close())

	t.Run("a configuration that states no tolerance is enough", func(t *testing.T) {
		require.NoError(t, os.WriteFile(config, []byte("audit_file = 'audit.jsonl'\nbatch_dir = 'plain'\n"), 0o600))

		require.NoError(t, run("--config", config))
		require.DirExists(t, filepath.Join(dir, "plain", "000001"))
	})

	t.Run("a key the configuration does not have", func(t *testing.T) {
		write("audit_file = 'audit.jsonl'\nbatch_dirs = 'batches'\n")

		require.ErrorContains(t, run("--config", config), "the configuration has no key named batch_dirs")
	})

	t.Run("no configuration", func(t *testing.T) {
		require.ErrorContains(t, run(), "--config is not set")
	})

	t.Run("no directory for the batches", func(t *testing.T) {
		write("audit_file = 'audit.jsonl'\n")

		require.ErrorContains(t, run("--config", config), "batch_dir is not set")
	})

	t.Run("no audit record named", func(t *testing.T) {
		write("batch_dir = 'batches'\n")

		require.ErrorContains(t, run("--config", config), "audit_file is not set")
	})

	t.Run("an audit record that is not there", func(t *testing.T) {
		write("audit_file = 'audit.jsonl'\nbatch_dir = 'none'\n")

		err := run("--config", config, "--audit-file", filepath.Join(dir, "other.jsonl"))
		require.ErrorIs(t, err, os.ErrNotExist)
		require.NoDirExists(t, filepath.Join(dir, "none", "000001"))
	})

	t.Run("batches another run holds", func(t *testing.T) {
		write("audit_file = 'audit.jsonl'\nbatch_dir = 'held'\n")
		store, err := anchor.OpenStore(filepath.Join(dir, "held"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })

		require.ErrorIs(t, run("--config", config), anchor.ErrLocked)
	})

	t.Run("an audit record that is not the one read before", func(t *testing.T) {
		write("audit_file = 'audit.jsonl'\nbatch_dir = 'batches'\n")
		require.NoError(t, run("--config", config, "--batch-dir", filepath.Join(dir, "flagged")))
		require.DirExists(t, filepath.Join(dir, "flagged", "000001"))
		require.NoError(t, run("--config", config))

		// The record loses its last line.
		content, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
		require.NoError(t, err)
		lines := strings.SplitAfter(string(content), "\n")
		require.NoError(t, os.WriteFile(filepath.Join(dir, "audit.jsonl"), []byte(lines[0]), 0o600))

		require.ErrorIs(t, run("--config", config), audit.ErrChanged)
		require.NoDirExists(t, filepath.Join(dir, "batches", "000002"))
	})
}

// testInclusion returns where a transaction that carries the record of batch could be on chain.
func testInclusion(t *testing.T, batch *anchor.Batch) anchor.Inclusion {
	t.Helper()

	// {309: the chunk array}, in the tagged form of auxiliary data.
	auxiliary := append([]byte{0xd9, 0x01, 0x03, 0xa1, 0x00, 0xa1, 0x19, 0x01, 0x35}, batch.Metadatum()...)
	hash := blake2b.Sum256(auxiliary)
	// [{0: [], 1: [], 2: 0, 7: the hash of the auxiliary data}, {}, true, the auxiliary data]
	transaction := append([]byte{0x84, 0xa4, 0x00, 0x80, 0x01, 0x80, 0x02, 0x00, 0x07, 0x58, 0x20}, hash[:]...)
	transaction = append(transaction, 0xa0, 0xf5)

	return anchor.Inclusion{
		BlockHash:   [sha256.Size]byte{0xb1},
		BlockHeight: 4_100_200,
		BlockTime:   time.Date(2026, time.December, 28, 21, 30, 5, 0, time.UTC),
		Network:     "preprod",
		Slot:        91_000_333,
		Transaction: append(transaction, auxiliary...),
	}
}

// testOperator starts the proxy command in front of an MCP server with one tool.
// It returns the path of the proxy's configuration, which names an audit record and a directory of batches beside
// it, and a session an end-user has with the proxy.
func testOperator(t *testing.T) (string, *client.Session) {
	t.Helper()

	server := mcp.NewServer(&mcp.Implementation{Name: "notes", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "echo"}, func(
		context.Context, *mcp.CallToolRequest, struct{},
	) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "done"}}}, nil, nil
	})
	upstream := httptest.NewServer(mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true},
	))
	t.Cleanup(upstream.Close)

	dir := t.TempDir()
	key, err := keyfile.Create(filepath.Join(dir, "operator.pem"))
	require.NoError(t, err)
	did, err := didkey.FromPublicKey(key.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	config := filepath.Join(dir, "proxy.toml")
	require.NoError(t, os.WriteFile(config, []byte("listen = '127.0.0.1:0'\n"+
		"upstream = '"+upstream.URL+"'\n"+
		"key_file = 'operator.pem'\n"+
		"audit_file = 'audit.jsonl'\n"+
		"batch_dir = 'batches'\n"+
		"terms = 'required'\n"+
		testTolerance), 0o600))

	ctx, cancel := context.WithCancel(t.Context())
	out, outWriter := io.Pipe()
	cmd := newRootCmd()
	cmd.SetOut(outWriter)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"proxy", "--config", config})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		// CloseWithError always returns nil.
		_ = outWriter.CloseWithError(cmd.ExecuteContext(ctx))
	}()
	// The command must stop before the temporary directory is removed.
	t.Cleanup(func() {
		cancel()
		<-stopped
	})
	line, err := bufio.NewReader(out).ReadString('\n')
	require.NoError(t, err)
	address, found := strings.CutPrefix(line, "listening on ")
	require.True(t, found, line)
	address, found = strings.CutSuffix(address, " as "+did+"\n")
	require.True(t, found, line)

	session, err := client.Connect(ctx, client.Config{
		AuditKey: bytes.Repeat([]byte{7}, receipt.AuditKeyMinBytes),
		Endpoint: "http://" + address + "/mcp",
		Operator: did,
		Record:   testRecorder{},
		Terms: []byte(`{"version":"1.1","rules":[{"context_scope":"notes","conditions":` +
			`{"custody":{"operator":"federated_operator"},"retention":{"max_seconds":3600}}}]}`),
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, session.Close()) })

	return config, session
}

// testRun runs the command with args and returns what it wrote to standard output and to standard error.
func testRun(t *testing.T, args ...string) (stdout string, stderr string, err error) {
	t.Helper()

	var out, notes bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&notes)
	cmd.SetArgs(args)
	err = cmd.Execute()

	return out.String(), notes.String(), err
}

// testServedLine returns an audit line that says a request was served with made, after change is applied to it.
func testServedLine(t *testing.T, made receipt.Receipt, change func(r *receipt.Receipt)) string {
	t.Helper()

	change(&made)
	line, err := json.Marshal(audit.Entry{Outcome: audit.OutcomeServed, Receipt: &made})
	require.NoError(t, err)

	return string(line) + "\n"
}

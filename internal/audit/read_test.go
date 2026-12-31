package audit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/freehold-earth/freehold/internal/receipt"
	"github.com/freehold-earth/freehold/internal/spal"
)

func TestReadServed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = log.Close() })

	first := testServe(t, log, "req-1")
	require.NoError(t, log.Record(Entry{Time: time.Unix(3, 0).UTC(), Outcome: OutcomeRefused, Method: "tools/call"}))
	require.NoError(t, log.Record(Entry{Time: time.Unix(4, 0).UTC(), Outcome: OutcomeFailed, Method: "tools/call"}))
	second := testServe(t, log, "req-2")

	got, err := ReadServed(path, Position{})
	require.NoError(t, err)
	require.Equal(t, []receipt.Receipt{first, second}, got.Receipts)
	require.Zero(t, got.Unreadable)

	content := testContent(t, path)
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	last := sha256.Sum256([]byte(lines[len(lines)-1]))
	require.Equal(t, Position{Offset: int64(len(content)), LineHash: hex.EncodeToString(last[:])}, got.End)

	t.Run("nothing new", func(t *testing.T) {
		again, err := ReadServed(path, got.End)
		require.NoError(t, err)
		require.Equal(t, Served{End: got.End}, again)
	})

	t.Run("only the lines after the place", func(t *testing.T) {
		third := testServe(t, log, "req-3")

		next, err := ReadServed(path, got.End)
		require.NoError(t, err)
		require.Equal(t, []receipt.Receipt{third}, next.Receipts)
		require.Equal(t, int64(len(testContent(t, path))), next.End.Offset)
	})
}

func TestReadServed_Changed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := Open(path)
	require.NoError(t, err)
	testServe(t, log, "req-1")
	testServe(t, log, "req-2")
	require.NoError(t, log.Close())
	whole, err := ReadServed(path, Position{})
	require.NoError(t, err)
	content := testContent(t, path)

	before, after, _ := strings.CutLast(content, "req-2")
	otherLast := before + "req-9" + after

	cases := []struct {
		name    string
		from    Position
		content string
	}{
		{name: "a record cut short", from: whole.End, content: content[:len(content)/2]},
		{name: "a record of the same length with another last line", from: whole.End, content: otherLast},
		{
			name:    "a place that is not the end of a line",
			from:    Position{Offset: whole.End.Offset - 1, LineHash: whole.End.LineHash},
			content: content,
		},
		{name: "a place before the record", from: Position{Offset: -1}, content: content},
		{
			name:    "the start of the record with a line named",
			from:    Position{LineHash: whole.End.LineHash},
			content: content,
		},
		{name: "a place with no line named", from: Position{Offset: whole.End.Offset}, content: content},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			changed := filepath.Join(t.TempDir(), "audit.jsonl")
			require.NoError(t, os.WriteFile(changed, []byte(tc.content), ownerOnly))

			_, err := ReadServed(changed, tc.from)
			require.ErrorIs(t, err, ErrChanged)
		})
	}
}

func TestReadServed_NoRecord(t *testing.T) {
	_, err := ReadServed(filepath.Join(t.TempDir(), "audit.jsonl"), Position{})
	require.ErrorIs(t, err, fs.ErrNotExist)
}

func TestReadServed_PartLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := Open(path)
	require.NoError(t, err)
	first := testServe(t, log, "req-1")
	require.NoError(t, log.Close())
	whole := testContent(t, path)

	// A failed write cut a line short, and opening the record again ended that line.
	// The last line is still being written.
	other := "\n" + `{"outcome":"served"}` + "\n" + `{}` + "\n" + `null` + "\n" + `{"outcome":"sent"}` + "\n"
	content := whole + whole[:len(whole)/2] + "\n" + other + whole + whole[:len(whole)/2]
	require.NoError(t, os.WriteFile(path, []byte(content), ownerOnly))

	got, err := ReadServed(path, Position{})
	require.NoError(t, err)
	require.Equal(t, []receipt.Receipt{first, first}, got.Receipts)
	require.Equal(t, 6, got.Unreadable)
	half := whole[:len(whole)/2]
	unfinished := half[strings.LastIndex(half, "\n")+1:]
	require.NotEmpty(t, unfinished)
	require.Equal(t, int64(len(content)-len(unfinished)), got.End.Offset)

	// The last line is read once it is whole.
	require.NoError(t, os.WriteFile(path, []byte(content+whole[len(whole)/2:]), ownerOnly))
	next, err := ReadServed(path, got.End)
	require.NoError(t, err)
	require.Equal(t, []receipt.Receipt{first}, next.Receipts)
}

// testContent returns the content of the file at path.
func testContent(t *testing.T, path string) string {
	t.Helper()

	content, err := os.ReadFile(path)
	require.NoError(t, err)

	return string(content)
}

// testServe records an accepted line and a served line for the request requestID, and returns the receipt.
func testServe(t *testing.T, log *Log, requestID string) receipt.Receipt {
	t.Helper()

	signed, err := receipt.Sign(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), receipt.Statement{
		Conditions: spal.Conditions{
			Custody:     spal.CustodyFederatedOperator,
			Training:    spal.TrainingForbidden,
			Aggregation: spal.AggregationForbidden,
			Resale:      spal.ResaleForbidden,
		},
		RequestID: requestID,
		ServedAt:  time.Unix(2, 0),
	})
	require.NoError(t, err)
	require.NoError(
		t,
		log.Record(
			Entry{Time: time.Unix(1, 0).UTC(), Outcome: OutcomeAccepted, Method: "tools/call", RequestID: requestID},
		),
	)
	require.NoError(t, log.Record(Entry{
		Time: time.Unix(2, 0).
			UTC(),
		Outcome:   OutcomeServed,
		Method:    "tools/call",
		RequestID: requestID,
		Receipt:   &signed,
	}))

	return signed
}

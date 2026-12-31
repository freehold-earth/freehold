package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/freehold-earth/freehold/internal/receipt"
)

const (
	// lineEnd ends each line of a record.
	lineEnd = '\n'

	// lineStep is the number of bytes first read to find the start of a line from its end.
	lineStep = 4096
)

// ErrChanged is returned when a record is not the one a position was taken from.
var ErrChanged = errors.New("audit record is not the one that was read before")

// Position is a place in a record, at the end of a line.
// The zero Position is the start of the record.
type Position struct {
	// Offset is the number of bytes of the record before the place.
	Offset int64 `json:"offset"`

	// LineHash is the SHA-256 of the line that ends at the place, without its line ending, in lowercase hex.
	// It is empty at the start of the record.
	LineHash string `json:"line_hash,omitzero"`
}

// Served is the receipts in a stretch of a record.
type Served struct {
	// End is the place where the stretch ends, and so where the next stretch starts.
	End Position

	// Receipts is the receipt of each served line in the stretch, in the order of the lines.
	Receipts []receipt.Receipt

	// Unreadable is the number of lines in the stretch that are not audit lines: a line that is not a JSON object,
	// has no outcome a record can state, or is served and holds no receipt.
	// A failed write leaves such a line.
	Unreadable int
}

// Valid reports whether p can be a place in a record: the start, or the end of a line that p names.
func (p Position) Valid() bool {
	return p.Offset >= 0 && (p.Offset == 0) == (p.LineHash == "")
}

// ReadServed reads the record in the file at path from the place from to its last whole line.
// A last line that has no line ending is not read, because it may still be being written.
// What it read is on disk when it returns, so a place it returns stays in the record through a loss of power.
// It returns ErrChanged when the record does not hold the line that from names, ending at from.
func ReadServed(path string, from Position) (served Served, err error) {
	file, err := os.Open(path)
	if err != nil {
		return Served{}, fmt.Errorf("opening the audit record: %w", err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil && err == nil {
			served, err = Served{}, fmt.Errorf("closing the audit record: %w", closeErr)
		}
	}()

	if err := checkPosition(file, from); err != nil {
		return Served{}, err
	}
	if _, err := file.Seek(from.Offset, io.SeekStart); err != nil {
		return Served{}, fmt.Errorf("reading the audit record: %w", err)
	}

	served = Served{End: from}
	lines := bufio.NewReader(file)
	for {
		line, err := lines.ReadBytes(lineEnd)
		if errors.Is(err, io.EOF) {
			// What is left has no line ending.
			break
		}
		if err != nil {
			return Served{}, fmt.Errorf("reading the audit record: %w", err)
		}
		served.End.Offset += int64(len(line))
		line = line[:len(line)-1]
		served.End.LineHash = lineHash(line)

		var entry Entry
		decodeErr := json.Unmarshal(line, &entry)
		switch {
		case decodeErr != nil:
			served.Unreadable++
		case entry.Outcome == OutcomeAccepted, entry.Outcome == OutcomeFailed, entry.Outcome == OutcomeRefused:
			// Only a served line holds a receipt.
		case entry.Outcome != OutcomeServed || entry.Receipt == nil:
			served.Unreadable++
		default:
			served.Receipts = append(served.Receipts, *entry.Receipt)
		}
	}

	// A writer's line can be read before the writer has put it on disk.
	if err := syncRecord(path, file); err != nil {
		return Served{}, fmt.Errorf("putting the audit record on disk: %w", err)
	}

	return served, nil
}

// checkPosition returns ErrChanged when the record in file does not hold the line that position names, ending at position.
func checkPosition(file *os.File, position Position) error {
	if !position.Valid() {
		return fmt.Errorf("%w: not a place in a record", ErrChanged)
	}
	if position.Offset == 0 {
		return nil
	}
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("reading the audit record: %w", err)
	}
	if position.Offset > info.Size() {
		return fmt.Errorf("%w: it is shorter than it was", ErrChanged)
	}

	// The line is read from its end backwards, in steps that double until one holds its start.
	for size := int64(lineStep); ; size *= 2 {
		start := max(0, position.Offset-size)
		read := make([]byte, position.Offset-start)
		if _, err := file.ReadAt(read, start); err != nil {
			return fmt.Errorf("reading the audit record: %w", err)
		}
		if read[len(read)-1] != lineEnd {
			return fmt.Errorf("%w: no line ends where the last one did", ErrChanged)
		}
		line := read[:len(read)-1]
		before := bytes.LastIndexByte(line, lineEnd)
		if before < 0 && start > 0 {
			continue
		}
		if lineHash(line[before+1:]) != position.LineHash {
			return fmt.Errorf("%w: the last line read is not there", ErrChanged)
		}

		return nil
	}
}

// lineHash returns the SHA-256 of line in lowercase hex.
func lineHash(line []byte) string {
	sum := sha256.Sum256(line)

	return hex.EncodeToString(sum[:])
}

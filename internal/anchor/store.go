package anchor

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"

	"github.com/freehold-earth/freehold/internal/audit"
	"github.com/freehold-earth/freehold/internal/fsync"
)

const (
	// batchNameFormat is the format of the name of a batch in a store, from the batch's number.
	batchNameFormat = "%06d"

	// lockFile is the name of the file in a store that a Store holds a lock on.
	lockFile = ".lock"

	// storeMode is the permissions of a store's directory.
	storeMode = 0o700
)

// errStoreClosed is returned when a closed Store is used.
var errStoreClosed = fmt.Errorf("the batches are closed: %w", os.ErrClosed)

// Store is a directory of saved batches, in the order they were added.
// A Store is made by OpenStore, and no other Store can use its directory until it is closed.
// NOTE: A Store is not safe for concurrent use.
type Store struct {
	// closed says that Close was called.
	closed bool

	// dir is the path of the directory.
	dir string

	// lock is the open lock file, which holds the directory for this Store.
	lock *os.File
}

// OpenStore opens the store in the directory dir, and makes the directory when it is not there.
// The directory that holds dir must be there, and the caller must be able to read it.
// It removes what a save that did not finish left in the directory.
// It returns ErrLocked when another Store holds the directory.
// It returns ErrShared when an account other than the caller's can change the directory.
// NOTE: The caller must call Close.
func OpenStore(dir string) (*Store, error) {
	// A trailing separator would make the directory its own parent.
	dir = filepath.Clean(dir)
	if err := os.Mkdir(dir, storeMode); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("opening the batches: %w", err)
	}
	// An earlier call may have made the directory and stopped before this step, so every call takes it.
	if err := fsync.Dir(filepath.Dir(dir)); err != nil {
		return nil, fmt.Errorf("opening the batches: putting the directory that holds them on disk: %w", err)
	}
	if err := checkOwnerOnly(dir); err != nil {
		return nil, fmt.Errorf("opening the batches: %w", err)
	}
	lock, err := openLock(filepath.Join(dir, lockFile))
	if err != nil {
		return nil, fmt.Errorf("opening the batches at %s: %w", dir, err)
	}

	store := &Store{dir: dir, lock: lock}
	if err := store.removeStaging(); err != nil {
		return nil, errors.Join(fmt.Errorf("opening the batches: %w", err), lock.Close())
	}

	return store, nil
}

// Add saves batch as the newest batch of the store, with readTo as the place its receipts were read up to.
// It returns the name of the batch's directory in the store, and os.ErrClosed when the store is closed.
func (s *Store) Add(batch *Batch, readTo audit.Position) (string, error) {
	if s.closed {
		return "", errStoreClosed
	}
	last, err := s.lastBatchNumber()
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf(batchNameFormat, last+1)
	if err := batch.Save(filepath.Join(s.dir, name), readTo); err != nil {
		return "", err
	}

	return name, nil
}

// Close releases the directory.
// It returns os.ErrClosed when the store is already closed.
func (s *Store) Close() error {
	if s.closed {
		return errStoreClosed
	}
	s.closed = true

	return s.lock.Close()
}

// ReadTo returns the place the receipts of the newest batch were read up to.
// It is the start of a record when the store holds no batch.
// It returns ErrSaved when the newest batch is not as Batch.Save writes one, and os.ErrClosed when the store is closed.
func (s *Store) ReadTo() (audit.Position, error) {
	if s.closed {
		return audit.Position{}, errStoreClosed
	}
	last, err := s.lastBatchNumber()
	if err != nil {
		return audit.Position{}, err
	}
	if last == 0 {
		return audit.Position{}, nil
	}
	_, readTo, err := Load(filepath.Join(s.dir, fmt.Sprintf(batchNameFormat, last)))

	return readTo, err
}

// lastBatchNumber returns the number of the newest batch, and zero when the store holds no batch.
// It returns ErrSaved when an entry named as Add names a batch is not a directory.
func (s *Store) lastBatchNumber() (uint64, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0, fmt.Errorf("listing the batches: %w", err)
	}

	var last uint64
	for _, entry := range entries {
		number, err := strconv.ParseUint(entry.Name(), 10, 64)
		if err != nil || fmt.Sprintf(batchNameFormat, number) != entry.Name() {
			continue
		}
		// Skipping it would make Add pick its name for the next batch, and fail on it in every run.
		if !entry.IsDir() {
			return 0, fmt.Errorf("%w: %s is not a directory", ErrSaved, filepath.Join(s.dir, entry.Name()))
		}
		last = max(last, number)
	}

	return last, nil
}

// removeStaging removes the staging directories that a save left in the store.
func (s *Store) removeStaging() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		staged, err := filepath.Match(stagingPattern, entry.Name())
		if err != nil {
			return err
		}
		if !staged || !entry.IsDir() {
			continue
		}
		if err := os.RemoveAll(filepath.Join(s.dir, entry.Name())); err != nil {
			return err
		}
	}

	return nil
}

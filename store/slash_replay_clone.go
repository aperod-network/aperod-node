package store

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// CloneDisposable makes an independent copy of a disposable replay database at
// dst. Immutable LevelDB table files are hard-linked, so the cost does not grow
// with the size of the state; only the manifest and journals are copied.
//
// The source is closed while its files are collected and then reopened. The
// caller must own it exclusively: it must never be used on a node's live
// database, and no iterator, snapshot or write may be in flight.
func (d *DB) CloneDisposable(dst string) (_ *DB, err error) {
	if err := os.Mkdir(dst, 0o700); err != nil {
		return nil, fmt.Errorf("clone database: destination must be new: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(dst))
		}
	}()
	if err := d.db.Close(); err != nil {
		return nil, fmt.Errorf("clone database: close source: %w", err)
	}
	copyErr := linkDatabaseFiles(d.path, dst)
	reopened, openErr := Open(d.path)
	if openErr == nil {
		d.db = reopened.db
	}
	if err := errors.Join(copyErr, openErr); err != nil {
		return nil, fmt.Errorf("clone database: %w", err)
	}
	return Open(dst)
}

func linkDatabaseFiles(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		// LOCK and the info log are per-handle; the log is appended in place,
		// so sharing it would let one copy write into the other.
		if name == "LOCK" || name == "LOG" || name == "LOG.old" {
			continue
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("unexpected database entry %s", name)
		}
		from, to := filepath.Join(src, name), filepath.Join(dst, name)
		if strings.HasSuffix(name, ".ldb") || strings.HasSuffix(name, ".sst") {
			err = os.Link(from, to)
		} else {
			err = copyDatabaseFile(from, to)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func copyDatabaseFile(from, to string) (err error) {
	in, err := os.Open(from) // #nosec G304 -- entry of the owned disposable database
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, out.Close()) }()
	_, err = io.Copy(out, in)
	return err
}

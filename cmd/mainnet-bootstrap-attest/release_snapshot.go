package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/aperod/aperod/internal/checkedio"
)

// Compressed UTXO snapshots are not small JSON attestation documents. Hash them
// as bounded streams without increasing the shared 16 MiB document-read limit.
const maxNativeSnapshotBytes int64 = 2 << 30

func startupSnapshotSHA256(path string) (string, error) {
	return boundedSnapshotSHA256(path, maxNativeSnapshotBytes)
}

func boundedSnapshotSHA256(path string, limit int64) (string, error) {
	if limit < 1 || limit > maxNativeSnapshotBytes {
		return "", errors.New("release: invalid startup snapshot size limit")
	}
	// #nosec G703 -- Snapshot member of the operator-selected, signature-verified immutable payload; no remote path is accepted.
	before, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("inspect startup snapshot: %w", err)
	}
	if !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > limit {
		return "", errors.New("release: startup snapshot must be a nonempty regular file within the compressed-size limit")
	}
	// #nosec G304 G703 -- Fixed member of the already signature-verified, read-only release payload; inode identity is checked after opening.
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open startup snapshot: %w", err)
	}
	defer checkedio.LogClose(slog.Default(), file, "startup snapshot digest")
	opened, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("stat opened startup snapshot: %w", err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) ||
		opened.Size() != before.Size() {
		return "", errors.New("release: startup snapshot changed before hashing")
	}
	hash := sha256.New()
	read, err := io.Copy(hash, io.LimitReader(file, limit+1))
	if err != nil {
		return "", fmt.Errorf("hash startup snapshot: %w", err)
	}
	after, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("stat hashed startup snapshot: %w", err)
	}
	// #nosec G703 -- Recheck the same approved snapshot path after bounded hashing; reject replacement and symbolic links.
	current, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("reinspect startup snapshot: %w", err)
	}
	if read != before.Size() || read > limit || after.Size() != before.Size() ||
		!after.ModTime().Equal(before.ModTime()) || !current.Mode().IsRegular() ||
		!os.SameFile(before, current) {
		return "", errors.New("release: startup snapshot changed during hashing")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

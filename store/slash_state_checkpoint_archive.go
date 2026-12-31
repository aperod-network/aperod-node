package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

const (
	slashStateCheckpointArchiveManifest = "checkpoint.bin"
	slashStateCheckpointArchiveFileMode = 0o600
	slashStateCheckpointArchiveDirMode  = 0o700
)

func slashCheckpointUint64FromInt64(value int64) (uint64, error) {
	if value < 0 {
		return 0, fmt.Errorf("slash checkpoint archive: negative byte count %d", value)
	}
	return uint64(value), nil // #nosec G115 -- negative values are rejected immediately above.
}

// SlashStateCheckpointPayload is one full canonical consensus-state
// serialization. Reader must provide exactly Size bytes. Payloads are supplied
// in core.SlashStateCheckpointSections order and are written without loading
// them completely into memory.
type SlashStateCheckpointPayload struct {
	Name   string
	Size   uint64
	Reader io.Reader
}

// SlashStateCheckpointArchive retains the verified checkpoint and open,
// read-only file descriptors for every section. Keeping descriptors open after
// hashing prevents a path replacement from swapping validated state bytes
// before restore.
type SlashStateCheckpointArchive struct {
	Checkpoint core.SlashStateCheckpoint
	files      map[string]*os.File
	sizes      map[string]int64
}

// SaveSlashStateCheckpointArchive writes a private, immutable archive directory.
// The destination must not already exist. The checkpoint signature and chain
// anchor are verified before any output is created.
func SaveSlashStateCheckpointArchive(
	ctx context.Context,
	path string,
	checkpoint core.SlashStateCheckpoint,
	expectedGenesis crypto.Hash32,
	activationHeight uint64,
	expectedCanonicalHash crypto.Hash32,
	committee []crypto.ValidatorPubKey,
	thresholdPPM uint32,
	payloads []SlashStateCheckpointPayload,
) (err error) {
	return saveSlashStateCheckpointArchive(
		availableDiskBytes, ctx, path, checkpoint, expectedGenesis,
		activationHeight, expectedCanonicalHash, committee, thresholdPPM, payloads,
	)
}

func saveSlashStateCheckpointArchive(
	freeBytes diskFreeBytesFunc,
	ctx context.Context,
	path string,
	checkpoint core.SlashStateCheckpoint,
	expectedGenesis crypto.Hash32,
	activationHeight uint64,
	expectedCanonicalHash crypto.Hash32,
	committee []crypto.ValidatorPubKey,
	thresholdPPM uint32,
	payloads []SlashStateCheckpointPayload,
) (err error) {
	if ctx == nil {
		return fmt.Errorf("slash checkpoint archive: context is required")
	}
	if freeBytes == nil {
		return fmt.Errorf("slash checkpoint archive: filesystem space checker is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if path == "" {
		return fmt.Errorf("slash checkpoint archive: destination path is required")
	}
	if err := core.VerifySlashStateCheckpoint(
		checkpoint, expectedGenesis, activationHeight, expectedCanonicalHash,
		committee, thresholdPPM,
	); err != nil {
		return fmt.Errorf("slash checkpoint archive: certificate verification failed: %w", err)
	}
	required := core.SlashStateCheckpointSections()
	if len(payloads) != len(required) {
		return fmt.Errorf("slash checkpoint archive: exactly %d complete sections required", len(required))
	}
	var totalPayloadSize uint64
	for i, payload := range payloads {
		if payload.Name != required[i] || payload.Reader == nil ||
			payload.Size > uint64(1<<63-1) ||
			checkpoint.Sections[i].Name != payload.Name ||
			checkpoint.Sections[i].Digest == (crypto.Hash32{}) {
			return fmt.Errorf("slash checkpoint archive: missing, reordered, oversized, or unreadable section %q", required[i])
		}
		if payload.Size > ^uint64(0)-totalPayloadSize {
			return fmt.Errorf("slash checkpoint archive: total state size overflows")
		}
		totalPayloadSize += payload.Size
	}
	if totalPayloadSize > (^uint64(0)-logicalBackupWriteSafetyBytes)/2 {
		return fmt.Errorf("slash checkpoint archive: disk reservation overflows")
	}
	requiredDisk := totalPayloadSize*2 + logicalBackupWriteSafetyBytes
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("slash checkpoint archive: resolve destination: %w", err)
	}
	absolutePath = filepath.Clean(absolutePath)
	parent, err := filepath.EvalSymlinks(filepath.Dir(absolutePath))
	if err != nil {
		return fmt.Errorf("slash checkpoint archive: resolve existing parent: %w", err)
	}
	absolutePath = filepath.Join(parent, filepath.Base(absolutePath))
	if err := checkBackupDiskSpace(parent, requiredDisk, freeBytes); err != nil {
		return fmt.Errorf("slash checkpoint archive: %w", err)
	}
	archiveName := filepath.Base(absolutePath)
	parentRoot, err := os.OpenRoot(parent)
	if err != nil {
		return fmt.Errorf("slash checkpoint archive: open destination parent: %w", err)
	}
	defer func() {
		if closeErr := parentRoot.Close(); closeErr != nil && err != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	if err := parentRoot.Mkdir(archiveName, slashStateCheckpointArchiveDirMode); err != nil {
		return fmt.Errorf("slash checkpoint archive: create destination (must be absent): %w", err)
	}
	created := true
	defer func() {
		if err != nil && created {
			if cleanupErr := parentRoot.RemoveAll(archiveName); cleanupErr != nil {
				err = fmt.Errorf("%w; remove incomplete checkpoint archive: %v", err, cleanupErr)
			}
		}
	}()
	archiveRoot, err := parentRoot.OpenRoot(archiveName)
	if err != nil {
		return fmt.Errorf("slash checkpoint archive: open created destination: %w", err)
	}
	defer func() {
		if closeErr := archiveRoot.Close(); closeErr != nil && err != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	if err := archiveRoot.Chmod(".", slashStateCheckpointArchiveDirMode); err != nil {
		return fmt.Errorf("slash checkpoint archive: restrict directory permissions: %w", err)
	}

	for i, payload := range payloads {
		if err := ctx.Err(); err != nil {
			return err
		}
		if payload.Name != required[i] || payload.Reader == nil ||
			payload.Size > uint64(1<<63-1) {
			return fmt.Errorf("slash checkpoint archive: missing, reordered, oversized, or unreadable section %q", required[i])
		}
		digest := checkpoint.Sections[i].Digest
		if checkpoint.Sections[i].Name != payload.Name || digest == (crypto.Hash32{}) {
			return fmt.Errorf("slash checkpoint archive: certificate section %q is not canonical", payload.Name)
		}
		fileName := payload.Name + ".bin"
		file, err := archiveRoot.OpenFile(fileName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, slashStateCheckpointArchiveFileMode)
		if err != nil {
			return fmt.Errorf("slash checkpoint archive: create section %q: %w", payload.Name, err)
		}
		hasher, digestResult, hashErr := core.NewSlashStateSectionDigestWriter(payload.Name, payload.Size)
		if hashErr != nil {
			_ = file.Close()
			return hashErr
		}
		source := slashCheckpointContextReader{ctx: ctx, reader: payload.Reader}
		written, copyErr := io.CopyN(io.MultiWriter(file, hasher), source, int64(payload.Size))
		writtenBytes, countErr := slashCheckpointUint64FromInt64(written)
		if countErr != nil {
			copyErr = errors.Join(copyErr, countErr)
		} else if copyErr == nil && writtenBytes != payload.Size {
			copyErr = io.ErrShortWrite
		}
		if copyErr == nil {
			var extra [1]byte
			n, readErr := source.Read(extra[:])
			if n != 0 || readErr == nil {
				copyErr = fmt.Errorf("section %q contains bytes beyond its declared length", payload.Name)
			} else if readErr != io.EOF {
				copyErr = fmt.Errorf("read section %q boundary: %w", payload.Name, readErr)
			}
		}
		if copyErr == nil {
			copyErr = file.Sync()
		}
		closeErr := file.Close()
		if copyErr != nil {
			return fmt.Errorf("slash checkpoint archive: write section %q: %w", payload.Name, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("slash checkpoint archive: close section %q: %w", payload.Name, closeErr)
		}
		actual, finishErr := digestResult()
		if finishErr != nil {
			return fmt.Errorf("slash checkpoint archive: finalize section %q digest: %w", payload.Name, finishErr)
		}
		if actual != digest {
			return fmt.Errorf("slash checkpoint archive: section %q does not match signed digest", payload.Name)
		}
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	encoded, err := checkpoint.MarshalBinary()
	if err != nil {
		return err
	}
	manifest, err := archiveRoot.OpenFile(slashStateCheckpointArchiveManifest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, slashStateCheckpointArchiveFileMode)
	if err != nil {
		return fmt.Errorf("slash checkpoint archive: create manifest: %w", err)
	}
	if _, err := manifest.Write(encoded); err != nil {
		_ = manifest.Close()
		return fmt.Errorf("slash checkpoint archive: write manifest: %w", err)
	}
	if err := manifest.Sync(); err != nil {
		_ = manifest.Close()
		return fmt.Errorf("slash checkpoint archive: sync manifest: %w", err)
	}
	if err := manifest.Close(); err != nil {
		return fmt.Errorf("slash checkpoint archive: close manifest: %w", err)
	}
	if err := syncSlashStateCheckpointArchiveRoot(archiveRoot); err != nil {
		return err
	}
	if err := syncSlashStateCheckpointArchiveRoot(parentRoot); err != nil {
		return fmt.Errorf("slash checkpoint archive: persist parent directory entry: %w", err)
	}

	archive, err := OpenSlashStateCheckpointArchive(
		absolutePath, expectedGenesis, activationHeight, expectedCanonicalHash,
		committee, thresholdPPM,
	)
	if err != nil {
		return err
	}
	if err := archive.Close(); err != nil {
		return fmt.Errorf("slash checkpoint archive: close verification handles: %w", err)
	}
	created = false
	return nil
}

// SaveCanonicalSlashStateCheckpointArchive writes the verified state archive
// outside the live LevelDB directory, then persists its immutable certificate
// only if that exact activation parent is canonical in the database. A complete
// archive left by a crash before certificate persistence may be retried
// idempotently, but a conflicting or partial destination is never overwritten.
func (d *DB) SaveCanonicalSlashStateCheckpointArchive(
	ctx context.Context,
	path string,
	checkpoint core.SlashStateCheckpoint,
	genesis crypto.Hash32,
	activationHeight uint64,
	committee []crypto.ValidatorPubKey,
	thresholdPPM uint32,
	payloads []SlashStateCheckpointPayload,
) error {
	if d == nil || d.db == nil {
		return fmt.Errorf("slash checkpoint archive: database is unavailable")
	}
	if ctx == nil {
		return fmt.Errorf("slash checkpoint archive: context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if path == "" {
		return fmt.Errorf("slash checkpoint archive: destination path is required")
	}
	if d.path != "" {
		sourcePath, err := filepath.Abs(d.path)
		if err != nil {
			return fmt.Errorf("slash checkpoint archive: resolve live database path: %w", err)
		}
		sourcePath, err = filepath.EvalSymlinks(sourcePath)
		if err != nil {
			return fmt.Errorf("slash checkpoint archive: resolve live database path: %w", err)
		}
		destinationPath, err := canonicalPathForCreate(path)
		if err != nil {
			return fmt.Errorf("slash checkpoint archive: resolve destination path: %w", err)
		}
		relative, err := filepath.Rel(sourcePath, destinationPath)
		if err != nil {
			return fmt.Errorf("slash checkpoint archive: compare database and destination paths: %w", err)
		}
		if relative == "." || (relative != ".." &&
			!strings.HasPrefix(relative, ".."+string(os.PathSeparator))) {
			return fmt.Errorf("slash checkpoint archive: destination must be outside the live database directory")
		}
	}

	if _, err := os.Lstat(path); err == nil {
		archive, openErr := OpenSlashStateCheckpointArchive(
			path, genesis, activationHeight, checkpoint.BlockHash, committee, thresholdPPM,
		)
		if openErr != nil {
			return fmt.Errorf("slash checkpoint archive: existing destination is not a complete verified archive: %w", openErr)
		}
		existing, existingErr := archive.Checkpoint.MarshalBinary()
		closeErr := archive.Close()
		desired, marshalErr := checkpoint.MarshalBinary()
		if existingErr != nil || marshalErr != nil ||
			!bytes.Equal(existing, desired) {
			return fmt.Errorf("slash checkpoint archive: existing destination contains a conflicting checkpoint")
		}
		if closeErr != nil {
			return closeErr
		}
	} else if os.IsNotExist(err) {
		if err := SaveSlashStateCheckpointArchive(
			ctx, path, checkpoint, genesis, activationHeight, checkpoint.BlockHash,
			committee, thresholdPPM, payloads,
		); err != nil {
			return err
		}
	} else {
		return fmt.Errorf("slash checkpoint archive: inspect destination: %w", err)
	}
	return d.SaveSlashStateCheckpoint(checkpoint, genesis, activationHeight, committee, thresholdPPM)
}

// OpenSlashStateCheckpointArchive verifies the certificate, exact state-domain
// inventory, file permissions, lengths, and streaming section digests. It
// returns pinned read-only descriptors for the verified payloads.
func OpenSlashStateCheckpointArchive(
	path string,
	expectedGenesis crypto.Hash32,
	activationHeight uint64,
	expectedCanonicalHash crypto.Hash32,
	committee []crypto.ValidatorPubKey,
	thresholdPPM uint32,
) (archive *SlashStateCheckpointArchive, retErr error) {
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("slash checkpoint archive: resolve archive path: %w", err)
	}
	absolutePath = filepath.Clean(absolutePath)
	archiveName := filepath.Base(absolutePath)
	if archiveName == string(os.PathSeparator) {
		return nil, fmt.Errorf("slash checkpoint archive: archive path must name a directory below its parent")
	}
	parentRoot, err := os.OpenRoot(filepath.Dir(absolutePath))
	if err != nil {
		return nil, fmt.Errorf("slash checkpoint archive: open archive parent: %w", err)
	}
	defer func() {
		if closeErr := parentRoot.Close(); closeErr != nil && retErr != nil {
			retErr = errors.Join(retErr, closeErr)
		}
	}()
	info, err := parentRoot.Lstat(archiveName)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
		info.Mode().Perm() != slashStateCheckpointArchiveDirMode {
		return nil, fmt.Errorf("slash checkpoint archive: directory missing, unsafe, or not private: %v", err)
	}
	root, err := parentRoot.OpenRoot(archiveName)
	if err != nil {
		return nil, fmt.Errorf("slash checkpoint archive: open archive directory: %w", err)
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil && retErr != nil {
			retErr = errors.Join(retErr, closeErr)
		}
	}()
	openedRootInfo, err := root.Stat(".")
	if err != nil || !openedRootInfo.IsDir() ||
		openedRootInfo.Mode().Perm() != slashStateCheckpointArchiveDirMode ||
		!os.SameFile(info, openedRootInfo) {
		return nil, fmt.Errorf("slash checkpoint archive: directory changed while opening")
	}
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, fmt.Errorf("slash checkpoint archive: list entries: %w", err)
	}
	required := core.SlashStateCheckpointSections()
	if len(entries) != len(required)+1 {
		return nil, fmt.Errorf("slash checkpoint archive: unexpected file inventory")
	}
	expectedFiles := make(map[string]struct{}, len(required)+1)
	expectedFiles[slashStateCheckpointArchiveManifest] = struct{}{}
	for _, name := range required {
		expectedFiles[name+".bin"] = struct{}{}
	}
	for _, entry := range entries {
		if _, ok := expectedFiles[entry.Name()]; !ok || entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("slash checkpoint archive: unexpected or symlink entry %q", entry.Name())
		}
	}
	manifestInfo, err := root.Lstat(slashStateCheckpointArchiveManifest)
	if err != nil || !manifestInfo.Mode().IsRegular() ||
		manifestInfo.Mode().Perm() != slashStateCheckpointArchiveFileMode ||
		manifestInfo.Size() < 0 || manifestInfo.Size() > 1<<20 {
		return nil, fmt.Errorf("slash checkpoint archive: manifest missing, unsafe, or oversized")
	}
	manifest, err := root.Open(slashStateCheckpointArchiveManifest)
	if err != nil {
		return nil, fmt.Errorf("slash checkpoint archive: open manifest: %w", err)
	}
	openedManifestInfo, statErr := manifest.Stat()
	if statErr != nil || !openedManifestInfo.Mode().IsRegular() ||
		openedManifestInfo.Mode().Perm() != slashStateCheckpointArchiveFileMode ||
		openedManifestInfo.Size() < 0 || openedManifestInfo.Size() > 1<<20 ||
		!os.SameFile(manifestInfo, openedManifestInfo) {
		closeErr := manifest.Close()
		return nil, errors.Join(
			fmt.Errorf("slash checkpoint archive: manifest changed while opening"),
			closeErr,
		)
	}
	currentManifestInfo, lstatErr := root.Lstat(slashStateCheckpointArchiveManifest)
	if lstatErr != nil || !currentManifestInfo.Mode().IsRegular() ||
		!os.SameFile(openedManifestInfo, currentManifestInfo) {
		closeErr := manifest.Close()
		return nil, errors.Join(
			fmt.Errorf("slash checkpoint archive: manifest changed while verifying"),
			closeErr,
		)
	}
	manifestBytes, readErr := io.ReadAll(io.LimitReader(manifest, (1<<20)+1))
	closeErr := manifest.Close()
	if readErr != nil {
		return nil, fmt.Errorf("slash checkpoint archive: read manifest: %w", readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("slash checkpoint archive: close manifest: %w", closeErr)
	}
	if len(manifestBytes) > 1<<20 {
		return nil, fmt.Errorf("slash checkpoint archive: manifest grew beyond its size limit")
	}
	checkpoint, err := core.DecodeSlashStateCheckpoint(manifestBytes)
	if err != nil {
		return nil, err
	}
	if err := core.VerifySlashStateCheckpoint(
		checkpoint, expectedGenesis, activationHeight, expectedCanonicalHash,
		committee, thresholdPPM,
	); err != nil {
		return nil, fmt.Errorf("slash checkpoint archive: certificate verification failed: %w", err)
	}
	archive = &SlashStateCheckpointArchive{
		Checkpoint: checkpoint,
		files:      make(map[string]*os.File, len(required)),
		sizes:      make(map[string]int64, len(required)),
	}
	fail := func(openErr error) error {
		if closeErr := archive.Close(); closeErr != nil {
			openErr = errors.Join(openErr, closeErr)
		}
		return openErr
	}
	for i, name := range required {
		fileName := name + ".bin"
		fileInfo, err := root.Lstat(fileName)
		if err != nil || !fileInfo.Mode().IsRegular() ||
			fileInfo.Mode().Perm() != slashStateCheckpointArchiveFileMode ||
			fileInfo.Size() < 0 {
			return nil, fail(fmt.Errorf("slash checkpoint archive: section %q missing or unsafe", name))
		}
		file, err := root.Open(fileName)
		if err != nil {
			return nil, fail(fmt.Errorf("slash checkpoint archive: open section %q: %w", name, err))
		}
		openedInfo, err := file.Stat()
		if err != nil || !openedInfo.Mode().IsRegular() ||
			openedInfo.Mode().Perm() != slashStateCheckpointArchiveFileMode ||
			openedInfo.Size() < 0 || openedInfo.Size() != fileInfo.Size() ||
			!os.SameFile(fileInfo, openedInfo) {
			openErr := fmt.Errorf("slash checkpoint archive: section %q changed while opening", name)
			if closeErr := file.Close(); closeErr != nil {
				openErr = errors.Join(openErr, closeErr)
			}
			return nil, fail(openErr)
		}
		currentInfo, err := root.Lstat(fileName)
		if err != nil || !currentInfo.Mode().IsRegular() || !os.SameFile(openedInfo, currentInfo) {
			openErr := fmt.Errorf("slash checkpoint archive: section %q changed while verifying", name)
			if closeErr := file.Close(); closeErr != nil {
				openErr = errors.Join(openErr, closeErr)
			}
			return nil, fail(openErr)
		}
		sectionSize, err := slashCheckpointUint64FromInt64(openedInfo.Size())
		if err != nil {
			if closeErr := file.Close(); closeErr != nil {
				err = errors.Join(err, closeErr)
			}
			return nil, fail(err)
		}
		actual, err := core.SlashStateSectionDigestFromReader(name, sectionSize, file)
		if err != nil {
			digestErr := fmt.Errorf("slash checkpoint archive: section %q failed digest verification: %w", name, err)
			if closeErr := file.Close(); closeErr != nil {
				digestErr = errors.Join(digestErr, closeErr)
			}
			return nil, fail(digestErr)
		}
		if actual != checkpoint.Sections[i].Digest {
			digestErr := fmt.Errorf("slash checkpoint archive: section %q digest mismatch", name)
			if closeErr := file.Close(); closeErr != nil {
				digestErr = errors.Join(digestErr, closeErr)
			}
			return nil, fail(digestErr)
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			seekErr := fmt.Errorf("slash checkpoint archive: rewind section %q: %w", name, err)
			if closeErr := file.Close(); closeErr != nil {
				seekErr = errors.Join(seekErr, closeErr)
			}
			return nil, fail(seekErr)
		}
		archive.files[name] = file
		archive.sizes[name] = openedInfo.Size()
	}
	return archive, nil
}

// Section returns a bounded ReaderAt for a verified section. The reader is
// valid until the archive is closed.
func (a *SlashStateCheckpointArchive) Section(name string) (io.ReaderAt, int64, error) {
	if a == nil {
		return nil, 0, fmt.Errorf("slash checkpoint archive: archive is closed")
	}
	file, ok := a.files[name]
	if !ok {
		return nil, 0, fmt.Errorf("slash checkpoint archive: section %q is unavailable", name)
	}
	return file, a.sizes[name], nil
}

// Close releases all pinned section files.
func (a *SlashStateCheckpointArchive) Close() error {
	if a == nil {
		return nil
	}
	var firstErr error
	for name, file := range a.files {
		if err := file.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("slash checkpoint archive: close section %q: %w", name, err)
		}
		delete(a.files, name)
	}
	return firstErr
}

func syncSlashStateCheckpointArchiveRoot(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("slash checkpoint archive: open directory for sync: %w", err)
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		if closeErr != nil {
			syncErr = errors.Join(syncErr, closeErr)
		}
		return fmt.Errorf("slash checkpoint archive: sync directory: %w", syncErr)
	}
	// A successful directory Sync is the durability boundary. Do not turn a
	// later descriptor-close error into a failed save that removes the durable archive.
	return nil
}

type slashCheckpointContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r slashCheckpointContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

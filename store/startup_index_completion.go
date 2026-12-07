package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/aperod/aperod/crypto"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/util"
)

// StartupIndexCompletionVersion is the on-disk encoding version for the
// startup-index completion marker.
const (
	StartupIndexCompletionVersion     uint32 = 1
	startupIndexCompletionKey                = "startup/index-completion"
	startupIndexCompletionMagic              = "AIDX"
	startupIndexCompletionPayloadSize        = 4 + 4 + 8 + 32
	startupIndexCompletionValueSize          = startupIndexCompletionPayloadSize + 32
)

// StartupIndexCompletion certifies that the rebuildable UTXO, spent-key-image,
// spent-UTXO, stake-block, and ring-member indexes were complete at one exact
// canonical tip. It is not a general database-integrity or consensus proof.
type StartupIndexCompletion struct {
	Version   uint32
	TipHeight uint64
	TipHash   crypto.Hash32
}

// GetBlockHashByHeight returns the exact canonical height-index value. It is
// exposed separately so a full startup-index rebuild can verify that decoded
// block bodies agree with both their parent chain and the height index.
func (d *DB) GetBlockHashByHeight(height uint64) (crypto.Hash32, error) {
	var hash crypto.Hash32
	value, err := d.get(heightKey(height))
	if err != nil || value == nil {
		return hash, err
	}
	if len(value) != len(hash) {
		return hash, fmt.Errorf("store: height %d hash index has %d bytes, want %d",
			height, len(value), len(hash))
	}
	copy(hash[:], value)
	return hash, nil
}

// Matches reports whether the completion record is bound to the supplied tip.
func (c StartupIndexCompletion) Matches(height uint64, hash crypto.Hash32) bool {
	return c.Version == StartupIndexCompletionVersion &&
		c.TipHeight == height &&
		c.TipHash == hash &&
		hash != (crypto.Hash32{})
}

func startupIndexCompletionMetaKey() []byte {
	return append(append([]byte(nil), prefixMeta...), []byte(startupIndexCompletionKey)...)
}

func encodeStartupIndexCompletion(c StartupIndexCompletion) []byte {
	payload := make([]byte, startupIndexCompletionPayloadSize)
	copy(payload[:4], startupIndexCompletionMagic)
	binary.LittleEndian.PutUint32(payload[4:8], c.Version)
	binary.LittleEndian.PutUint64(payload[8:16], c.TipHeight)
	copy(payload[16:48], c.TipHash[:])
	checksum := sha256.Sum256(payload)
	return append(payload, checksum[:]...)
}

func decodeStartupIndexCompletion(value []byte) (StartupIndexCompletion, error) {
	var completion StartupIndexCompletion
	if len(value) != startupIndexCompletionValueSize {
		return completion, fmt.Errorf("store: startup index completion has %d bytes, want %d",
			len(value), startupIndexCompletionValueSize)
	}
	payload := value[:startupIndexCompletionPayloadSize]
	if !bytes.Equal(payload[:4], []byte(startupIndexCompletionMagic)) {
		return completion, fmt.Errorf("store: startup index completion magic is invalid")
	}
	checksum := sha256.Sum256(payload)
	if !bytes.Equal(value[startupIndexCompletionPayloadSize:], checksum[:]) {
		return completion, fmt.Errorf("store: startup index completion checksum is invalid")
	}
	completion.Version = binary.LittleEndian.Uint32(payload[4:8])
	if completion.Version != StartupIndexCompletionVersion {
		return StartupIndexCompletion{}, fmt.Errorf("store: unsupported startup index completion version %d",
			completion.Version)
	}
	completion.TipHeight = binary.LittleEndian.Uint64(payload[8:16])
	copy(completion.TipHash[:], payload[16:48])
	if completion.TipHash == (crypto.Hash32{}) {
		return StartupIndexCompletion{}, fmt.Errorf("store: startup index completion has an empty tip hash")
	}
	return completion, nil
}

// LoadStartupIndexCompletion returns the durable completion record. A malformed
// record is an error, not a missing record, so callers fail closed.
func (d *DB) LoadStartupIndexCompletion() (StartupIndexCompletion, bool, error) {
	value, err := d.get(startupIndexCompletionMetaKey())
	if err != nil {
		return StartupIndexCompletion{}, false, err
	}
	if value == nil {
		return StartupIndexCompletion{}, false, nil
	}
	completion, err := decodeStartupIndexCompletion(value)
	if err != nil {
		return StartupIndexCompletion{}, false, err
	}
	return completion, true, nil
}

// ReadStartupIndexCompletionOnly reads the marker from an existing database
// without recovery, compaction, writes, or database creation.
func ReadStartupIndexCompletionOnly(path string) (completion StartupIndexCompletion, found bool, retErr error) {
	db, err := OpenReadOnly(path)
	if err != nil {
		return completion, false, err
	}
	defer func() {
		if err := db.Close(); err != nil {
			completion = StartupIndexCompletion{}
			found = false
			retErr = fmt.Errorf("close read-only startup index marker database: %w", err)
		}
	}()
	return db.LoadStartupIndexCompletion()
}

func (d *DB) currentTipForIndexCompletion() (crypto.Hash32, uint64, error) {
	var hash crypto.Hash32
	hashBytes, err := d.GetMeta("tip/hash")
	if err != nil {
		return hash, 0, err
	}
	if hashBytes == nil {
		heightBytes, heightErr := d.GetMeta("tip/height")
		if heightErr != nil {
			return hash, 0, heightErr
		}
		if heightBytes != nil {
			return hash, 0, fmt.Errorf("store: canonical tip height exists without a tip hash")
		}
		return hash, 0, nil
	}
	if len(hashBytes) != len(hash) {
		return hash, 0, fmt.Errorf("store: canonical tip hash has %d bytes, want %d",
			len(hashBytes), len(hash))
	}
	copy(hash[:], hashBytes)
	heightBytes, err := d.GetMeta("tip/height")
	if err != nil {
		return crypto.Hash32{}, 0, err
	}
	if len(heightBytes) != 8 {
		return crypto.Hash32{}, 0, fmt.Errorf("store: canonical tip height has %d bytes, want 8",
			len(heightBytes))
	}
	height := binary.LittleEndian.Uint64(heightBytes)
	indexedHash, err := d.get(heightKey(height))
	if err != nil {
		return hash, 0, fmt.Errorf("store: read canonical height index at %d: %w", height, err)
	}
	if len(indexedHash) != len(hash) || !bytes.Equal(indexedHash, hash[:]) {
		return hash, 0, fmt.Errorf("store: canonical tip metadata does not match height index at %d", height)
	}
	return hash, height, nil
}

// StoreStartupIndexCompletionAtTip publishes a completion record only after
// the database's current canonical tip matches it. The synced write is a
// durability barrier for the index writes issued before this call.
func (d *DB) StoreStartupIndexCompletionAtTip(height uint64, hash crypto.Hash32) error {
	if hash == (crypto.Hash32{}) {
		return fmt.Errorf("store: refusing startup index completion with empty tip hash")
	}
	d.canonicalMu.Lock()
	defer d.canonicalMu.Unlock()

	currentHash, currentHeight, err := d.currentTipForIndexCompletion()
	if err != nil {
		return fmt.Errorf("store: read canonical tip for startup index completion: %w", err)
	}
	if currentHeight != height || currentHash != hash {
		return fmt.Errorf("store: startup index completion tip %d/%x does not match canonical tip %d/%x",
			height, hash, currentHeight, currentHash)
	}
	completion := StartupIndexCompletion{
		Version:   StartupIndexCompletionVersion,
		TipHeight: height,
		TipHash:   hash,
	}
	return d.db.Put(startupIndexCompletionMetaKey(), encodeStartupIndexCompletion(completion),
		&opt.WriteOptions{Sync: true})
}

// AdvanceStartupIndexCompletion advances a trusted completion record by one
// canonical block. A stale, missing, or forked parent is rejected.
func (d *DB) AdvanceStartupIndexCompletion(height uint64, hash, parentHash crypto.Hash32) error {
	if height == 0 || hash == (crypto.Hash32{}) || parentHash == (crypto.Hash32{}) {
		return fmt.Errorf("store: invalid block identity for startup index completion")
	}
	d.canonicalMu.Lock()
	defer d.canonicalMu.Unlock()

	currentHash, currentHeight, err := d.currentTipForIndexCompletion()
	if err != nil {
		return fmt.Errorf("store: read canonical tip while advancing startup index completion: %w", err)
	}
	if currentHeight != height || currentHash != hash {
		return fmt.Errorf("store: block %d/%x is not the current canonical tip %d/%x",
			height, hash, currentHeight, currentHash)
	}
	previous, found, err := d.LoadStartupIndexCompletion()
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("store: startup index completion is missing before block %d", height)
	}
	if previous.Matches(height, hash) {
		return nil // idempotent retry after the marker write succeeded.
	}
	if previous.TipHeight != height-1 || previous.TipHash != parentHash {
		return fmt.Errorf("store: startup index completion parent mismatch before block %d", height)
	}
	next := StartupIndexCompletion{
		Version:   StartupIndexCompletionVersion,
		TipHeight: height,
		TipHash:   hash,
	}
	return d.db.Put(startupIndexCompletionMetaKey(), encodeStartupIndexCompletion(next),
		&opt.WriteOptions{Sync: true})
}

// ResetStartupDerivedIndexes removes indexes and counters that can be rebuilt
// from canonical blocks. Canonical blocks, height mappings, AVM state, and
// unrelated metadata are deliberately preserved. Completion/readiness markers
// are removed in one synced batch before deleting any derived entries, so an
// interrupted reset cannot leave a partial index advertised as complete.
func (d *DB) ResetStartupDerivedIndexes() error {
	d.canonicalMu.Lock()
	defer d.canonicalMu.Unlock()
	d.ringMu.Lock()
	defer d.ringMu.Unlock()

	metadataBatch := new(leveldb.Batch)
	for _, key := range [][]byte{
		startupIndexCompletionMetaKey(),
		append(append([]byte(nil), prefixMeta...), []byte("ring-member-index-v1")...),
		append(append([]byte(nil), prefixMeta...), []byte("txidx_complete_height")...),
		append(append([]byte(nil), prefixMeta...), []byte("tx_total")...),
		ringSamplingCountKey,
	} {
		metadataBatch.Delete(key)
	}
	if err := d.db.Write(metadataBatch, &opt.WriteOptions{Sync: true}); err != nil {
		return fmt.Errorf("store: invalidate startup-index readiness metadata: %w", err)
	}
	for _, prefix := range [][]byte{
		append(append([]byte(nil), prefixMeta...), []byte("active_utxo_count/")...),
		prefixUTXO,
		prefixKeyImage,
		prefixSpentUTXO,
		prefixStakeBlock,
		prefixRingMember,
		ringSamplingSlotPrefix,
		ringSamplingReversePrefix,
		prefixTxIdx,
		append(append([]byte(nil), prefixMeta...), []byte("active_utxo_count/")...),
	} {
		if err := d.clearPrefixSync(prefix); err != nil {
			return fmt.Errorf("store: clear rebuildable index %q: %w", prefix, err)
		}
	}
	return nil
}

func (d *DB) clearPrefixSync(prefix []byte) error {
	iter := d.db.NewIterator(util.BytesPrefix(prefix), nil)
	defer iter.Release()

	batch := new(leveldb.Batch)
	pending := 0
	flush := func() error {
		if pending == 0 {
			return nil
		}
		if err := d.db.Write(batch, &opt.WriteOptions{Sync: true}); err != nil {
			return err
		}
		batch.Reset()
		pending = 0
		return nil
	}
	for iter.Next() {
		batch.Delete(append([]byte(nil), iter.Key()...))
		pending++
		if pending >= 4096 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := iter.Error(); err != nil {
		return err
	}
	return flush()
}

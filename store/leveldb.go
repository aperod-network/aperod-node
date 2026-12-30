// Package store provides LevelDB-backed persistent storage for the Aperod node.
// All block data, UTXO set entries, and node metadata are stored here.
package store

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/util"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

// Key prefixes separate different namespaces in the single LevelDB instance.
var (
	prefixBlock      = []byte("b/")  // b/<hash32>              → Block JSON
	prefixHeight     = []byte("h/")  // h/<uint64>              → hash32 (canonical height index)
	prefixUTXO       = []byte("u/")  // u/<txhash32><outIdx4>   → UTXO JSON (all outputs ever created)
	prefixKeyImage   = []byte("k/")  // k/<keyimage32>          → 0x01 (spent)
	prefixMeta       = []byte("m/")  // m/<key>                 → value (metadata)
	prefixTxIdx      = []byte("t/")  // t/<txhash32>            → height[8]+txIdx[4] (tx location)
	prefixSpentUTXO  = []byte("su/") // su/<txhash32><outIdx4>  → 0x01 (spent-UTXO fast-start index)
	prefixRingMember = []byte("rm/") // rm/<oneTimePub32>        → StoredUTXO JSON (all canonical outputs)
	prefixStakeBlock = []byte("sb/") // sb/<height8>            → 0x01 (block contains stake txs)
	prefixAVM        = []byte("a/")  // a/<opaque AVM key>       → contract state/code/receipt
)

// DB wraps a LevelDB database with typed methods for blockchain data.
type DB struct {
	db            *leveldb.DB
	path          string
	canonicalMu   sync.Mutex
	proposalMu    sync.Mutex // serializes read/check/fsync of local signing reservations
	ringMu        sync.Mutex // serializes canonical rm/ and dense sampling-index writes
	slashReplayMu sync.Mutex // serializes resource-intensive isolated slash-proof replay
}

// Open opens or creates a LevelDB database at path.
func Open(path string) (*DB, error) {
	if err := CheckRingMaintenanceFence(path); err != nil {
		return nil, err
	}
	opts := &opt.Options{
		BlockCacheCapacity:  32 * opt.MiB,
		WriteBuffer:         16 * opt.MiB,
		CompactionTableSize: 4 * opt.MiB,
	}
	db, err := leveldb.OpenFile(path, opts)
	if err != nil {
		return nil, fmt.Errorf("open leveldb %s: %w", path, err)
	}
	return &DB{db: db, path: path}, nil
}

// OpenReadOnly opens an existing LevelDB without recovery, compaction or writes.
// The caller must close the returned handle.
func OpenReadOnly(path string) (*DB, error) {
	if err := CheckRingMaintenanceFence(path); err != nil {
		return nil, err
	}
	// LevelDB's storage opener can create a directory or LOCK even when its
	// database options say read-only. Reject missing/uninitialised targets
	// before handing the path to it; verification must not create its evidence.
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("open leveldb read-only %s: %w", path, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("open leveldb read-only %s: database path is not a directory", path)
	}
	current, err := os.Stat(filepath.Join(path, "CURRENT"))
	if err != nil {
		return nil, fmt.Errorf("open leveldb read-only %s: %w", path, err)
	}
	if !current.Mode().IsRegular() {
		return nil, fmt.Errorf("open leveldb read-only %s: CURRENT is not a regular file", path)
	}
	opts := &opt.Options{ReadOnly: true, ErrorIfMissing: true}
	db, err := leveldb.OpenFile(path, opts)
	if err != nil {
		return nil, fmt.Errorf("open leveldb read-only %s: %w", path, err)
	}
	return &DB{db: db, path: path}, nil
}

// ReadTipOnly opens an existing LevelDB in read-only mode and returns its
// canonical tip without running recovery, compaction, or creating files.
// Maintenance commands use this to validate their target before any mutation.
func ReadTipOnly(path string) (tipHash crypto.Hash32, tipHeight uint64, retErr error) {
	wrapped, err := OpenReadOnly(path)
	if err != nil {
		return crypto.Hash32{}, 0, err
	}
	defer func() {
		if err := wrapped.Close(); err != nil {
			tipHash, tipHeight = crypto.Hash32{}, 0
			retErr = errors.Join(retErr, fmt.Errorf("close canonical tip database: %w", err))
		}
	}()

	hashBytes, err := wrapped.GetMeta("tip/hash")
	if err != nil {
		return crypto.Hash32{}, 0, fmt.Errorf("read canonical tip hash: %w", err)
	}
	if len(hashBytes) != len(crypto.Hash32{}) {
		return crypto.Hash32{}, 0, fmt.Errorf(
			"canonical tip hash metadata missing or malformed: got %d bytes, want %d",
			len(hashBytes), len(crypto.Hash32{}))
	}
	var hash crypto.Hash32
	copy(hash[:], hashBytes)
	if hash == (crypto.Hash32{}) {
		return crypto.Hash32{}, 0, fmt.Errorf("canonical tip hash metadata is all zeroes")
	}

	heightBytes, err := wrapped.GetMeta("tip/height")
	if err != nil {
		return crypto.Hash32{}, 0, fmt.Errorf("read canonical tip height: %w", err)
	}
	if len(heightBytes) != 8 {
		return crypto.Hash32{}, 0, fmt.Errorf(
			"canonical tip height metadata missing or malformed: got %d bytes, want 8",
			len(heightBytes))
	}
	height := binary.LittleEndian.Uint64(heightBytes)

	indexedHash, err := wrapped.get(heightKey(height))
	if err != nil {
		return crypto.Hash32{}, 0, fmt.Errorf("read canonical height index at %d: %w", height, err)
	}
	if len(indexedHash) != len(hash) || string(indexedHash) != string(hash[:]) {
		return crypto.Hash32{}, 0, fmt.Errorf(
			"canonical tip metadata does not match height index at %d", height)
	}
	blockKey := append(append([]byte{}, prefixBlock...), hash[:]...)
	hasBlock, err := wrapped.has(blockKey)
	if err != nil {
		return crypto.Hash32{}, 0, fmt.Errorf("check canonical tip block at %d: %w", height, err)
	}
	if !hasBlock {
		return crypto.Hash32{}, 0, fmt.Errorf("canonical tip block body missing at height %d", height)
	}
	return hash, height, nil
}

// OpenLPoDAuditReadOnly opens an existing database without allowing LevelDB
// recovery, repair, writes, or creation. It is intended only for offline
// historical-body audits of an explicitly supplied copied database.
func OpenLPoDAuditReadOnly(path string) (*DB, error) {
	if path == "" {
		return nil, fmt.Errorf("lpod audit: copied database path is required")
	}
	if _, err := os.Stat(filepath.Join(path, "LOCK")); err != nil {
		return nil, fmt.Errorf("lpod audit: copied database must already contain a LOCK file: %w", err)
	}
	db, err := leveldb.OpenFile(path, &opt.Options{
		ReadOnly:       true,
		ErrorIfMissing: true,
	})
	if err != nil {
		return nil, fmt.Errorf("lpod audit: open copied database read-only %s: %w", path, err)
	}
	return &DB{db: db, path: path}, nil
}

// Recover opens a LevelDB database using RecoverFile, which rebuilds the
// on-disk SST files from the WAL and MANIFEST.  Use this when the normal
// Open fails or when a startup integrity check detects that a putSync write
// is not surviving reopen (symptom: corrupted SST entry overrides WAL).
// After Recover returns the DB is fully consistent and can be used normally.
func Recover(path string) (*DB, error) {
	opts := &opt.Options{
		BlockCacheCapacity:  32 * opt.MiB,
		WriteBuffer:         16 * opt.MiB,
		CompactionTableSize: 4 * opt.MiB,
	}
	db, err := leveldb.RecoverFile(path, opts)
	if err != nil {
		return nil, fmt.Errorf("recover leveldb %s: %w", path, err)
	}
	return &DB{db: db, path: path}, nil
}

// Close closes the database.
func (d *DB) Close() error { return d.db.Close() }

// Compact triggers a full LevelDB compaction across the entire key range.
// This reclaims physical disk space that was logically freed by Delete calls
// (e.g. after pruning removes old TxData entries).  The operation is
// synchronous and may take several minutes on large databases; it is safe to
// interrupt — LevelDB remains consistent.  Call only when the node is stopped
// so LevelDB is not opened by two processes at the same time.
func (d *DB) Compact() error {
	return d.db.CompactRange(util.Range{})
}

// ─── Raw helpers ─────────────────────────────────────────────────────────────

func (d *DB) put(key, val []byte) error {
	return d.db.Put(key, val, nil)
}

// putSync writes key/val with fsync so the entry survives a subsequent
// process kill before a normal db.Close().  Use for critical repairs.
func (d *DB) putSync(key, val []byte) error {
	return d.db.Put(key, val, &opt.WriteOptions{Sync: true})
}

func (d *DB) get(key []byte) ([]byte, error) {
	val, err := d.db.Get(key, nil)
	if err == leveldb.ErrNotFound {
		return nil, nil
	}
	return val, err
}

func (d *DB) del(key []byte) error {
	return d.db.Delete(key, nil)
}

func (d *DB) has(key []byte) (bool, error) {
	return d.db.Has(key, nil)
}

// ─── Block storage ────────────────────────────────────────────────────────────

// StoredBlock is a JSON-serializable representation of a block.
// (In production use a more compact binary encoding like protobuf/CBOR.)
type StoredBlock struct {
	Height    uint64        `json:"height"`
	PrevHash  crypto.Hash32 `json:"prev_hash"`
	Hash      crypto.Hash32 `json:"hash"`
	Timestamp int64         `json:"timestamp"`
	Round     uint32        `json:"round"`
	TxCount   int           `json:"tx_count"`
	// Transactions are stored as raw JSON for simplicity.
	TxData []json.RawMessage `json:"tx_data,omitempty"`
}

// PutBlock persists a block.
// The block body and height-index entry are written atomically in a single
// fsynced batch so that a SIGKILL immediately after this call cannot leave
// the height index pointing at a missing block or vice-versa.
func (d *DB) PutBlock(hash crypto.Hash32, sb *StoredBlock) error {
	data, err := json.Marshal(sb)
	if err != nil {
		return fmt.Errorf("marshal block: %w", err)
	}
	blockKey := append(append([]byte{}, prefixBlock...), hash[:]...)
	hKey := heightKey(sb.Height)
	batch := new(leveldb.Batch)
	batch.Put(blockKey, data)
	batch.Put(hKey, hash[:])
	return d.db.Write(batch, &opt.WriteOptions{Sync: true})
}

// GetBlock retrieves a block by hash.
func (d *DB) GetBlock(hash crypto.Hash32) (*StoredBlock, error) {
	key := append(prefixBlock, hash[:]...)
	data, err := d.get(key)
	if err != nil || data == nil {
		return nil, err
	}
	return decodeStoredBlock(data, hash)
}

// decodeStoredBlock accepts both the legacy flattened database representation
// and the canonical core.Block representation used by newer Mainnet nodes.
// The expected key hash is checked in either format so a mismatched body cannot
// be silently returned as a valid block.
func decodeStoredBlock(data []byte, expectedHash crypto.Hash32) (*StoredBlock, error) {
	var sb StoredBlock
	if err := json.Unmarshal(data, &sb); err != nil {
		return nil, fmt.Errorf("unmarshal block: %w", err)
	}
	if sb.Hash != (crypto.Hash32{}) {
		if sb.Hash != expectedHash {
			return nil, fmt.Errorf("stored block hash does not match its database key")
		}
		return &sb, nil
	}

	var canonical struct {
		Header *core.BlockHeader `json:"Header"`
		Txs    []json.RawMessage `json:"Txs"`
	}
	if err := json.Unmarshal(data, &canonical); err != nil {
		return nil, fmt.Errorf("unmarshal canonical block: %w", err)
	}
	if canonical.Header == nil {
		return nil, fmt.Errorf("stored block has neither a flattened hash nor a canonical header")
	}
	canonicalHash := canonical.Header.Hash()
	if canonicalHash != expectedHash {
		return nil, fmt.Errorf("canonical block header hash does not match its database key")
	}
	sb.Height = canonical.Header.Height
	sb.PrevHash = canonical.Header.PrevHash
	sb.Hash = canonicalHash
	sb.Timestamp = canonical.Header.Timestamp
	sb.Round = canonical.Header.Round
	sb.TxCount = len(canonical.Txs)
	sb.TxData = canonical.Txs
	return &sb, nil
}

// GetBlockByHeight retrieves the canonical block hash at height h, then the block.
func (d *DB) GetBlockByHeight(height uint64) (*StoredBlock, error) {
	hKey := heightKey(height)
	hashBytes, err := d.get(hKey)
	if err != nil || hashBytes == nil {
		return nil, err
	}
	var hash crypto.Hash32
	copy(hash[:], hashBytes)
	block, err := d.GetBlock(hash)
	if err != nil || block == nil {
		return block, err
	}
	if block.Height != height {
		return nil, fmt.Errorf("block at height index %d declares height %d", height, block.Height)
	}
	return block, nil
}

// ─── UTXO storage ─────────────────────────────────────────────────────────────

// StoredUTXO is the persistent UTXO representation.
type StoredUTXO struct {
	TxHash         crypto.Hash32     `json:"tx_hash"`
	OutputIndex    uint32            `json:"output_index"`
	OneTimePub     crypto.Point32    `json:"one_time_pub"`
	TxPubKey       crypto.Point32    `json:"tx_pub_key"`
	AmountCommit   crypto.Commitment `json:"amount_commit"`
	EncAmount      [8]byte           `json:"enc_amount"`
	BlockHeight    uint64            `json:"block_height"`
	AmountNAPRO    uint64            `json:"amount_napro,string,omitempty"`
	ProtocolLocked bool              `json:"protocol_locked,omitempty"`
}

// PutUTXO persists a UTXO.
func (d *DB) PutUTXO(txHash crypto.Hash32, outIdx uint32, u *StoredUTXO) error {
	if u == nil {
		return fmt.Errorf("nil UTXO")
	}
	d.ringMu.Lock()
	defer d.ringMu.Unlock()
	data, err := json.Marshal(u)
	if err != nil {
		return err
	}
	batch := new(leveldb.Batch)
	batch.Put(utxoKey(txHash, outIdx), data)
	if err := d.newRingBatch(batch).putMember(u, data); err != nil {
		return err
	}
	return d.db.Write(batch, nil)
}

// GetUTXO retrieves a UTXO. Returns nil if not found.
func (d *DB) GetUTXO(txHash crypto.Hash32, outIdx uint32) (*StoredUTXO, error) {
	data, err := d.get(utxoKey(txHash, outIdx))
	if err != nil || data == nil {
		return nil, err
	}
	var u StoredUTXO
	if err := json.Unmarshal(data, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

// DeleteUTXO removes a rolled-back canonical output. Spending uses su/ markers,
// not this method: spent outputs must remain in the CLSAG anonymity set.
func (d *DB) DeleteUTXO(txHash crypto.Hash32, outIdx uint32) error {
	d.ringMu.Lock()
	defer d.ringMu.Unlock()
	u, err := d.GetUTXO(txHash, outIdx)
	if err != nil {
		return err
	}
	batch := new(leveldb.Batch)
	batch.Delete(utxoKey(txHash, outIdx))
	batch.Delete(spentUTXOKey(txHash, outIdx))
	if u != nil {
		if err := d.newRingBatch(batch).deleteMember(u.OneTimePub); err != nil {
			return err
		}
	}
	return d.db.Write(batch, &opt.WriteOptions{Sync: true})
}

func ringMemberKey(pub crypto.Point32) []byte {
	key := make([]byte, len(prefixRingMember)+len(pub))
	copy(key, prefixRingMember)
	copy(key[len(prefixRingMember):], pub[:])
	return key
}

// LookupRingMember resolves an authentic historical output by its one-time key.
func (d *DB) LookupRingMember(pub crypto.Point32) (*core.UTXO, error) {
	data, err := d.get(ringMemberKey(pub))
	if err != nil || data == nil {
		return nil, err
	}
	var u StoredUTXO
	if err := json.Unmarshal(data, &u); err != nil {
		return nil, err
	}
	if u.ProtocolLocked {
		return nil, nil
	}
	return storedToCoreUTXO(&u), nil
}

// EnsureRingMemberIndex backfills rm/ exactly once from the authoritative u/
// output store. New PutUTXO writes update both namespaces atomically.
func (d *DB) ensureLegacyRingMemberIndex() error {
	marker := []byte("ring-member-index-v1")
	if ready, err := d.get(append(prefixMeta, marker...)); err != nil {
		return err
	} else if ready != nil {
		return nil
	}
	// An unfinished legacy backfill must not leave an apparently ready ordinal
	// index. Sampling stays unavailable until the complete rm/ store is indexed.
	if err := d.db.Delete(ringSamplingCountKey, &opt.WriteOptions{Sync: true}); err != nil {
		return err
	}
	iter := d.db.NewIterator(util.BytesPrefix(prefixUTXO), nil)
	defer iter.Release()
	batch := new(leveldb.Batch)
	pending := 0
	for iter.Next() {
		var u StoredUTXO
		if err := json.Unmarshal(iter.Value(), &u); err != nil {
			return fmt.Errorf("decode UTXO for ring-member backfill: %w", err)
		}
		value := append([]byte(nil), iter.Value()...)
		batch.Put(ringMemberKey(u.OneTimePub), value)
		pending++
		if pending >= 10_000 {
			if err := d.db.Write(batch, nil); err != nil {
				return err
			}
			batch.Reset()
			pending = 0
		}
	}
	if err := iter.Error(); err != nil {
		return err
	}
	batch.Put(append(prefixMeta, marker...), []byte{0x01})
	return d.db.Write(batch, &opt.WriteOptions{Sync: true})
}

func storedToCoreUTXO(u *StoredUTXO) *core.UTXO {
	return &core.UTXO{
		TxHash: u.TxHash, OutputIndex: u.OutputIndex, OneTimePub: u.OneTimePub,
		TxPubKey: u.TxPubKey, AmountCommit: u.AmountCommit,
		EncAmount: u.EncAmount, BlockHeight: u.BlockHeight, ProtocolLocked: u.ProtocolLocked,
	}
}

// ─── Spent-UTXO fast-start index (su/) ───────────────────────────────────────
//
// The su/ namespace records which UTXOs have been spent so that
// IterActiveUTXOs can reconstruct the active set without scanning blocks.
// Entries are written by the OnUTXOSpent callback wired in main.go.  A
// transactional block rollback deletes the corresponding entry through
// OnUTXORestored before the node can continue.

// spentUTXOKey builds the su/ key for (txHash, outIdx).
func spentUTXOKey(txHash crypto.Hash32, outIdx uint32) []byte {
	key := make([]byte, len(prefixSpentUTXO)+32+4)
	n := copy(key, prefixSpentUTXO)
	copy(key[n:], txHash[:])
	binary.BigEndian.PutUint32(key[n+32:], outIdx)
	return key
}

// MarkUTXOSpent records that the output (txHash, outIdx) has been consumed by
// a spending transaction.  Called from the OnUTXOSpent callback wired in
// main.go; non-fatal on error (index is a startup-performance optimisation).
func (d *DB) MarkUTXOSpent(txHash crypto.Hash32, outIdx uint32) error {
	return d.put(spentUTXOKey(txHash, outIdx), []byte{0x01})
}

// UnmarkUTXOSpent removes a false-spent marker when the block that consumed an
// output is rolled back before becoming canonical.
func (d *DB) UnmarkUTXOSpent(txHash crypto.Hash32, outIdx uint32) error {
	return d.db.Delete(spentUTXOKey(txHash, outIdx), &opt.WriteOptions{Sync: true})
}

// IsUTXOSpent reports whether the given output has been marked as spent in the
// su/ index.  Returns false on any lookup error (conservative — treats unknown
// as unspent so callers can re-check with GetUTXO if needed).
func (d *DB) IsUTXOSpent(txHash crypto.Hash32, outIdx uint32) bool {
	data, err := d.get(spentUTXOKey(txHash, outIdx))
	return err == nil && data != nil
}

// SpentUTXOIndexSize returns the number of entries in the su/ index.
// Used at startup to detect whether the index has been populated by at least
// one previous full-scan run.
func (d *DB) SpentUTXOIndexSize() (int, error) {
	iter := d.db.NewIterator(util.BytesPrefix(prefixSpentUTXO), nil)
	defer iter.Release()
	n := 0
	for iter.Next() {
		n++
	}
	return n, iter.Error()
}

// IterActiveUTXOs calls fn for every UTXO that has NOT been marked spent.
// Phase 1 collects the complete su/ spent-set (a sequential scan with good
// locality); Phase 2 iterates u/ and skips any entry whose key appears in
// the spent-set.  This avoids N random point-lookups while still being a
// single linear pass over each namespace.
func (d *DB) IterActiveUTXOs(fn func(*StoredUTXO) error) error {
	// Phase 1: build in-memory spent-UTXO key set from su/.
	const keyLen = 36 // 32-byte txHash + 4-byte outIdx
	type utxoID [keyLen]byte
	spent := make(map[utxoID]struct{})
	spentIter := d.db.NewIterator(util.BytesPrefix(prefixSpentUTXO), nil)
	for spentIter.Next() {
		suffix := spentIter.Key()[len(prefixSpentUTXO):]
		if len(suffix) == keyLen {
			var id utxoID
			copy(id[:], suffix)
			spent[id] = struct{}{}
		}
	}
	spentIter.Release()
	if err := spentIter.Error(); err != nil {
		return fmt.Errorf("iter spent-utxo index: %w", err)
	}

	// Phase 2: iterate u/ and skip spent entries.
	iter := d.db.NewIterator(util.BytesPrefix(prefixUTXO), nil)
	defer iter.Release()
	for iter.Next() {
		var u StoredUTXO
		if err := json.Unmarshal(iter.Value(), &u); err != nil {
			return err
		}
		var id utxoID
		copy(id[:32], u.TxHash[:])
		binary.BigEndian.PutUint32(id[32:], u.OutputIndex)
		if _, isSpent := spent[id]; isSpent {
			continue
		}
		if err := fn(&u); err != nil {
			return err
		}
	}
	return iter.Error()
}

// IterAllUTXOKeys calls fn(txHash, outIdx) for every entry in the u/ index,
// including those that have already been marked spent in su/.  Used by
// --rebuild-spent-index to backfill su/ for UTXOs spent before the index
// was introduced.
func (d *DB) IterAllUTXOKeys(fn func(txHash crypto.Hash32, outIdx uint32)) error {
	iter := d.db.NewIterator(util.BytesPrefix(prefixUTXO), nil)
	defer iter.Release()
	const suffixLen = 32 + 4 // txHash (32 bytes) + outIdx (4 bytes, big-endian)
	for iter.Next() {
		suffix := iter.Key()[len(prefixUTXO):]
		if len(suffix) != suffixLen {
			continue
		}
		var h crypto.Hash32
		copy(h[:], suffix[:32])
		outIdx := binary.BigEndian.Uint32(suffix[32:])
		fn(h, outIdx)
	}
	return iter.Error()
}

// ─── Stake-block height index (sb/) ──────────────────────────────────────────
//
// The sb/ namespace records which block heights contain stake transactions.
// Together with the su/ index it lets the startup fast-path replay only the
// small fraction of blocks that carry stake logic, skipping the rest entirely.

// stakeBlockKey builds the sb/ key for height h.
func stakeBlockKey(h uint64) []byte {
	key := make([]byte, len(prefixStakeBlock)+8)
	n := copy(key, prefixStakeBlock)
	binary.BigEndian.PutUint64(key[n:], h)
	return key
}

// PutStakeBlockHeight records that height h contains stake transactions.
func (d *DB) PutStakeBlockHeight(h uint64) error {
	return d.put(stakeBlockKey(h), []byte{0x01})
}

// HasStakeBlockIndex returns true when the sb/ namespace has at least one
// entry, meaning PutStakeBlockHeight has been called during a prior run.
func (d *DB) HasStakeBlockIndex() (bool, error) {
	iter := d.db.NewIterator(util.BytesPrefix(prefixStakeBlock), nil)
	defer iter.Release()
	has := iter.Next()
	return has, iter.Error()
}

// IterStakeBlockHeights calls fn for every indexed stake-block height in
// ascending order.
func (d *DB) IterStakeBlockHeights(fn func(uint64) error) error {
	iter := d.db.NewIterator(util.BytesPrefix(prefixStakeBlock), nil)
	defer iter.Release()
	for iter.Next() {
		suffix := iter.Key()[len(prefixStakeBlock):]
		if len(suffix) != 8 {
			continue
		}
		h := binary.BigEndian.Uint64(suffix)
		if err := fn(h); err != nil {
			return err
		}
	}
	return iter.Error()
}

// ─── Key Image tracking ───────────────────────────────────────────────────────

// MarkKeyImageSpent records that a key image has been used.
// The key image is normalised to its canonical prime-order representative
// before storage so that any torsion variant maps to the same DB entry.
// If canonicalization fails (malformed / non-prime-order point), the raw
// key image is stored as a best-effort guard — consistent with the fallback
// in UTXOSet.MarkSpent so that the two indexes never disagree.
func (d *DB) MarkKeyImageSpent(ki crypto.KeyImage) error {
	return d.put(keyImageSpentKey(ki), []byte{0x01})
}

func keyImageSpentKey(ki crypto.KeyImage) []byte {
	canonical, err := crypto.CanonicalKeyImage(ki)
	if err != nil {
		// Store raw image; non-canonical torsion variants will
		// still be caught because IsKeyImageSpent has the same fallback.
		return append(append([]byte{}, prefixKeyImage...), ki[:]...)
	}
	return append(append([]byte{}, prefixKeyImage...), canonical[:]...)
}

// DeleteKeyImage removes a key image from the spent index.  Both the
// canonical and the raw byte forms are deleted so entries written via the
// MarkKeyImageSpent fallback path are also purged.  Used by the
// --rebuild-key-images repair flow to remove phantom "spent" entries that
// never appeared in any confirmed transaction (Task #1929).
func (d *DB) DeleteKeyImage(ki crypto.KeyImage) error {
	if canonical, err := crypto.CanonicalKeyImage(ki); err == nil {
		key := append(append([]byte{}, prefixKeyImage...), canonical[:]...)
		if delErr := d.db.Delete(key, nil); delErr != nil {
			return delErr
		}
	}
	rawKey := append(append([]byte{}, prefixKeyImage...), ki[:]...)
	return d.db.Delete(rawKey, nil)
}

// IsKeyImageSpent returns true if the key image has been recorded as spent.
// Normalises to the canonical representative before lookup so that any
// torsion variant of a spent key image is correctly detected as spent.
// Falls back to the raw key image on canonicalization failure, mirroring
// the MarkKeyImageSpent fallback path.
func (d *DB) IsKeyImageSpent(ki crypto.KeyImage) (bool, error) {
	canonical, err := crypto.CanonicalKeyImage(ki)
	if err != nil {
		key := append(append([]byte{}, prefixKeyImage...), ki[:]...)
		return d.has(key)
	}
	key := append(append([]byte{}, prefixKeyImage...), canonical[:]...)
	return d.has(key)
}

// ─── Metadata ─────────────────────────────────────────────────────────────────

// PutMeta stores a metadata key-value pair.
func (d *DB) PutMeta(key string, value []byte) error {
	k := append(prefixMeta, []byte(key)...)
	return d.put(k, value)
}

// PutMetaSync durably replaces an auxiliary job and its progress atomically.
func (d *DB) PutMetaSync(key string, value []byte) error {
	k := append(prefixMeta, []byte(key)...)
	return d.putSync(k, value)
}

// GetMeta retrieves a metadata value. Returns nil if not found.
func (d *DB) GetMeta(key string) ([]byte, error) {
	k := append(prefixMeta, []byte(key)...)
	return d.get(k)
}

// BindGuardianFundConfig durably binds this chain database to its first
// Guardian activation configuration. Once written, disabling or moving the
// activation is rejected so a restart cannot materialize a second reserve.
func (d *DB) BindGuardianFundConfig(height uint64, genesis crypto.Hash32) error {
	const key = "guardian_fund_binding_v1"
	existing, err := d.GetMeta(key)
	if err != nil {
		return fmt.Errorf("load guardian fund binding: %w", err)
	}
	if existing != nil {
		if len(existing) != 40 {
			return fmt.Errorf("guardian fund binding is corrupt")
		}
		boundHeight := binary.LittleEndian.Uint64(existing[:8])
		var boundGenesis crypto.Hash32
		copy(boundGenesis[:], existing[8:])
		if height == 0 || boundHeight != height || boundGenesis != genesis {
			return fmt.Errorf("guardian fund configuration conflicts with durable binding (height %d, genesis %x)", boundHeight, boundGenesis)
		}
		return nil
	}
	if height == 0 {
		return nil
	}
	value := make([]byte, 40)
	binary.LittleEndian.PutUint64(value[:8], height)
	copy(value[8:], genesis[:])
	if err := d.putSync(append(append([]byte{}, prefixMeta...), key...), value); err != nil {
		return fmt.Errorf("persist guardian fund binding: %w", err)
	}
	return nil
}

// AdminMintRecord stores an administrative mint's durable idempotency state.
// The record alone does not establish canonical transaction inclusion.
type AdminMintRecord struct {
	// State is intent, prepared, completed, or failed. Empty is accepted as
	// completed for records written by versions predating this state
	// machine.
	State      string        `json:"state,omitempty"`
	Failure    string        `json:"failure,omitempty"`
	Address    string        `json:"address"`
	AmountNAPR uint64        `json:"amount_napr"`
	TxHash     crypto.Hash32 `json:"tx_hash"`
	Height     uint64        `json:"height"`
}

// AdminMintRecordEntry describes the canonical record for an administrator mint.
type AdminMintRecordEntry struct {
	IdempotencyKey string
	Record         AdminMintRecord
}

// StoreAdminMintRecord synchronously persists an admin-mint state transition.
// Callers must write intent before scheduling and prepared before attempting
// the canonical chain commit. The synchronous write is the durable
// idempotency fence for this externally authorized operation.
func (d *DB) StoreAdminMintRecord(idempotencyKey string, record AdminMintRecord) error {
	value, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("store admin mint record: %w", err)
	}
	key := append(append([]byte{}, prefixMeta...), []byte("admin_mint/"+idempotencyKey)...)
	if err := d.putSync(key, value); err != nil {
		return fmt.Errorf("store admin mint record: %w", err)
	}
	return nil
}

// LoadAdminMintRecord reads the stored record for an idempotency key.
func (d *DB) LoadAdminMintRecord(idempotencyKey string) (record AdminMintRecord, found bool, err error) {
	value, err := d.GetMeta("admin_mint/" + idempotencyKey)
	if err != nil {
		return record, false, fmt.Errorf("load admin mint record: %w", err)
	}
	if value == nil {
		return record, false, nil
	}
	if err := json.Unmarshal(value, &record); err != nil {
		return record, false, fmt.Errorf("load admin mint record: corrupt value: %w", err)
	}
	return record, true, nil
}

// ListAdminMintRecords returns a consistent snapshot of all durable mint
// records. Startup reconciliation uses it to retire queued intents that are
// invalid under the active node configuration.
func (d *DB) ListAdminMintRecords() ([]AdminMintRecordEntry, error) {
	prefix := append(append([]byte(nil), prefixMeta...), []byte("admin_mint/")...)
	iter := d.db.NewIterator(util.BytesPrefix(prefix), nil)
	defer iter.Release()

	records := make([]AdminMintRecordEntry, 0)
	for iter.Next() {
		key := string(append([]byte(nil), iter.Key()[len(prefix):]...))
		if key == "" {
			return nil, fmt.Errorf("list admin mint records: empty idempotency key")
		}
		var record AdminMintRecord
		if err := json.Unmarshal(append([]byte(nil), iter.Value()...), &record); err != nil {
			return nil, fmt.Errorf("list admin mint records: corrupt record")
		}
		records = append(records, AdminMintRecordEntry{IdempotencyKey: key, Record: record})
	}
	if err := iter.Error(); err != nil {
		return nil, fmt.Errorf("list admin mint records: %w", err)
	}
	return records, nil
}

// ─── Staking pool ─────────────────────────────────────────────────────────────

// StoreStakingPoolRemaining persists the remaining staking reward pool in nAPRO.
// Called after every block accepted so the balance survives a restart.
func (d *DB) StoreStakingPoolRemaining(napro uint64) error {
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint64(buf, napro)
	return d.PutMeta("staking_pool_remaining", buf)
}

// LoadStakingPoolRemaining returns the stored staking pool balance in nAPRO.
// Returns (0, false, nil) if the value has never been stored (first boot with pool enabled).
func (d *DB) LoadStakingPoolRemaining() (napro uint64, found bool, err error) {
	v, err := d.GetMeta("staking_pool_remaining")
	if err != nil {
		return 0, false, err
	}
	if v == nil {
		return 0, false, nil
	}
	if len(v) != 8 {
		return 0, false, fmt.Errorf("store: staking_pool_remaining corrupted (%d bytes, want 8)", len(v))
	}
	return binary.LittleEndian.Uint64(v), true, nil
}

// StoreTxTotal persists the cumulative non-coinbase transaction count as a
// metadata value so the API server can restore the counter after a restart
// without scanning all blocks.
func (d *DB) StoreTxTotal(n int64) error {
	if n < 0 {
		return fmt.Errorf("store: tx_total cannot be negative")
	}
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint64(buf, uint64(n))
	return d.PutMeta("tx_total", buf)
}

// LoadTxTotal returns the stored cumulative transaction count.
// Returns (0, nil) if the value has never been stored (e.g. fresh chain).
func (d *DB) LoadTxTotal() (int64, error) {
	v, err := d.GetMeta("tx_total")
	if err != nil {
		return 0, err
	}
	if v == nil {
		return 0, nil
	}
	if len(v) != 8 {
		return 0, fmt.Errorf("store: tx_total metadata corrupted (got %d bytes, want 8)", len(v))
	}
	value := binary.LittleEndian.Uint64(v)
	if value > math.MaxInt64 {
		return 0, fmt.Errorf("store: tx_total metadata exceeds int64")
	}
	return int64(value), nil
}

// PutTip records the current canonical chain tip hash and height.
// Both metadata keys are written atomically in a single fsynced batch so
// that a SIGKILL cannot leave tip/hash and tip/height out of sync with
// each other or with the block data written by PutBlock/PutRawBlock.
func (d *DB) PutTip(hash crypto.Hash32, height uint64) error {
	d.canonicalMu.Lock()
	defer d.canonicalMu.Unlock()
	d.ringMu.Lock()
	defer d.ringMu.Unlock()
	var hb [8]byte
	binary.LittleEndian.PutUint64(hb[:], height)
	hashKey := append(append([]byte{}, prefixMeta...), []byte("tip/hash")...)
	heightKey2 := append(append([]byte{}, prefixMeta...), []byte("tip/height")...)
	batch := new(leveldb.Batch)
	ring := d.newRingBatch(batch)
	if err := d.restoreSale(batch, ring, hash, height); err != nil {
		return err
	}
	if err := d.restoreLPoDPool(batch, hash, height); err != nil {
		return err
	}
	if err := d.rollbackLPoDIndices(batch, ring, hash, height); err != nil {
		return err
	}
	batch.Put(hashKey, hash[:])
	batch.Put(heightKey2, hb[:])
	return d.db.Write(batch, &opt.WriteOptions{Sync: true})
}

// GetTip returns the stored tip hash and height. Returns zero values if not set.
func (d *DB) GetTip() (hash crypto.Hash32, height uint64, err error) {
	hb, err := d.GetMeta("tip/hash")
	if err != nil || hb == nil {
		return
	}
	copy(hash[:], hb)
	hbh, err := d.GetMeta("tip/height")
	if err != nil || len(hbh) < 8 {
		return
	}
	height = binary.LittleEndian.Uint64(hbh)
	return
}

// ─── Raw block storage ────────────────────────────────────────────────────────

// PutRawBlock stores a fully-serialized block (as raw bytes) keyed by its hash,
// and maintains the height → hash index. Used by node to persist core.Block data.
// Both entries are written atomically in a single fsynced batch so that a SIGKILL
// cannot leave a height-index entry pointing at a missing block or vice-versa.
func (d *DB) PutRawBlock(hash crypto.Hash32, height uint64, data []byte) error {
	blockKey := append(append([]byte{}, prefixBlock...), hash[:]...)
	hKey := heightKey(height)
	batch := new(leveldb.Batch)
	batch.Put(blockKey, data)
	batch.Put(hKey, hash[:])
	return d.db.Write(batch, &opt.WriteOptions{Sync: true})
}

// AVMWrite is one opaque AVM state mutation. A nil Value deletes Key.
type AVMWrite struct {
	Key   []byte
	Value []byte
}

// GetAVMState reads one value from the isolated AVM key namespace.
func (d *DB) GetAVMState(key []byte) ([]byte, bool, error) {
	if len(key) == 0 {
		return nil, false, fmt.Errorf("store: empty AVM key")
	}
	fullKey := append(append([]byte{}, prefixAVM...), key...)
	value, err := d.get(fullKey)
	return value, value != nil, err
}

// ApplyAVMState commits a standalone AVM write set atomically. Canonical block
// acceptance must use CommitRawBlockWithAVM instead so state and tip cannot
// diverge across a crash.
func (d *DB) ApplyAVMState(writes []AVMWrite) error {
	batch, err := avmBatch(writes)
	if err != nil {
		return err
	}
	return d.db.Write(batch, &opt.WriteOptions{Sync: true})
}

// CommitRawBlockWithAVM atomically fsyncs the block body, canonical height
// index, canonical tip, AVM write set and a per-height commitment marker.
func (d *DB) CommitRawBlockWithAVM(
	hash crypto.Hash32,
	height uint64,
	data []byte,
	writes []AVMWrite,
	writeSetCommitment crypto.Hash32,
	lpodSettlement ...*LPoDSettlement,
) error {
	return d.commitRawBlock(hash, height, data, writes, writeSetCommitment, nil, lpodSettlement)
}

// CommitRawBlockWithSale atomically commits a canonical block and its sale settlement.
func (d *DB) CommitRawBlockWithSale(hash crypto.Hash32, height uint64, data []byte, writes []AVMWrite,
	writeSetCommitment crypto.Hash32, saleSettlement *SaleSettlement, lpodSettlement ...*LPoDSettlement) error {
	return d.commitRawBlock(hash, height, data, writes, writeSetCommitment, saleSettlement, lpodSettlement)
}

func (d *DB) commitRawBlock(hash crypto.Hash32, height uint64, data []byte, writes []AVMWrite,
	writeSetCommitment crypto.Hash32, saleSettlement *SaleSettlement, lpodSettlement []*LPoDSettlement) error {
	d.canonicalMu.Lock()
	defer d.canonicalMu.Unlock()
	d.ringMu.Lock()
	defer d.ringMu.Unlock()
	if err := d.validateLPoDBlock(data, hash, height, lpodSettlement); err != nil {
		return err
	}
	if len(lpodSettlement) == 1 {
		if err := d.checkSaleGenesisFundingTransition(height, lpodSettlement[0],
			saleSettlement != nil && saleSettlement.Before == nil); err != nil {
			return err
		}
	}
	batch, err := avmBatch(writes)
	if err != nil {
		return err
	}
	ring := d.newRingBatch(batch)
	if err := d.appendSaleSettlement(batch, ring, data, hash, height, saleSettlement); err != nil {
		return err
	}
	// Reserve and carries share the same fsynced batch as the canonical tip.
	// With no approved source allocation there is no initial LPoD checkpoint.
	if err := d.appendLPoDSettlement(batch, hash, height, lpodSettlement); err != nil {
		return err
	}
	if len(lpodSettlement) == 1 && lpodSettlement[0] != nil && lpodSettlement[0].PositionProtocol {
		var block core.Block
		if err := json.Unmarshal(data, &block); err != nil {
			return err
		}
		if err := appendLPoDIndices(batch, ring, &block, false); err != nil {
			return err
		}
		if err := d.appendLPoDWalletIndex(batch, &block, lpodSettlement[0]); err != nil {
			return err
		}
	}
	// Preserve the historical best-effort key-image normalization semantics,
	// but commit these markers atomically with the canonical block and tip.
	// Invalid/non-JSON raw bodies were historically accepted by this low-level
	// storage method; leave their key-image index empty instead of introducing
	// a new rejection path. Production canonical blocks are serialized JSON.
	var committedBlock core.Block
	if json.Unmarshal(data, &committedBlock) == nil {
		for _, tx := range committedBlock.Txs {
			for _, input := range tx.Inputs {
				batch.Put(keyImageSpentKey(input.KeyImage), []byte{0x01})
			}
			if tx.IsStake() && len(tx.Extra) == core.StakePayloadSizeV4 {
				_, _, _, _, _, _, _, keyImage, _, decodeErr := core.DecodeStakeExtraV4(tx.Extra)
				if decodeErr != nil {
					return fmt.Errorf("decode stake key image for atomic index: %w", decodeErr)
				}
				batch.Put(keyImageSpentKey(keyImage), []byte{0x01})
			}
			images, err := core.CollateralMigrationKeyImages(tx)
			if err != nil {
				return fmt.Errorf("decode collateral key images for atomic index: %w", err)
			}
			for _, image := range images {
				batch.Put(keyImageSpentKey(image), []byte{0x01})
			}
		}
		if err := appendCanonicalSlashBranchBodyChunks(batch, &committedBlock, height, hash); err != nil {
			return err
		}
	}
	blockKey := append(append([]byte{}, prefixBlock...), hash[:]...)
	batch.Put(blockKey, data)
	batch.Put(heightKey(height), hash[:])

	var heightBytes [8]byte
	binary.LittleEndian.PutUint64(heightBytes[:], height)
	batch.Put(append(append([]byte{}, prefixMeta...), []byte("tip/hash")...), hash[:])
	batch.Put(append(append([]byte{}, prefixMeta...), []byte("tip/height")...), heightBytes[:])

	markerKey := append(append([]byte{}, prefixMeta...), []byte("avm/commit/")...)
	markerKey = append(markerKey, heightBytes[:]...)
	markerValue := make([]byte, 0, len(hash)+len(writeSetCommitment))
	markerValue = append(markerValue, hash[:]...)
	markerValue = append(markerValue, writeSetCommitment[:]...)
	batch.Put(markerKey, markerValue)
	return d.db.Write(batch, &opt.WriteOptions{Sync: true})
}

// GetAVMCommitment returns the canonical block hash and AVM write-set
// commitment recorded for a height.
func (d *DB) GetAVMCommitment(height uint64) (crypto.Hash32, crypto.Hash32, bool, error) {
	var heightBytes [8]byte
	binary.LittleEndian.PutUint64(heightBytes[:], height)
	key := append(append([]byte{}, prefixMeta...), []byte("avm/commit/")...)
	key = append(key, heightBytes[:]...)
	value, err := d.get(key)
	if err != nil || value == nil {
		return crypto.Hash32{}, crypto.Hash32{}, false, err
	}
	if len(value) != 64 {
		return crypto.Hash32{}, crypto.Hash32{}, false, fmt.Errorf("store: malformed AVM commitment at height %d", height)
	}
	var blockHash, commitment crypto.Hash32
	copy(blockHash[:], value[:32])
	copy(commitment[:], value[32:])
	return blockHash, commitment, true, nil
}

// IterAVMState visits every persisted AVM entry in key order. The slices passed
// to fn are copies and remain valid after fn returns.
func (d *DB) IterAVMState(fn func(key, value []byte) error) error {
	iter := d.db.NewIterator(util.BytesPrefix(prefixAVM), nil)
	defer iter.Release()
	for iter.Next() {
		key := append([]byte(nil), iter.Key()[len(prefixAVM):]...)
		value := append([]byte(nil), iter.Value()...)
		if err := fn(key, value); err != nil {
			return err
		}
	}
	return iter.Error()
}

// ReplaceAVMStateAndCommitment atomically replaces the complete AVM namespace
// and writes the canonical tip marker. It is used only by startup replay. A
// crash can therefore expose either the old state or the complete rebuilt
// state, never a partially rebuilt namespace.
func (d *DB) ReplaceAVMStateAndCommitment(
	writes []AVMWrite,
	height uint64,
	blockHash crypto.Hash32,
	writeSetCommitment crypto.Hash32,
) error {
	batch := new(leveldb.Batch)
	iter := d.db.NewIterator(util.BytesPrefix(prefixAVM), nil)
	for iter.Next() {
		batch.Delete(append([]byte(nil), iter.Key()...))
	}
	iter.Release()
	if err := iter.Error(); err != nil {
		return fmt.Errorf("store: scan AVM state for replacement: %w", err)
	}
	for _, write := range writes {
		if len(write.Key) == 0 || write.Value == nil {
			return fmt.Errorf("store: invalid AVM replacement entry")
		}
		fullKey := append(append([]byte{}, prefixAVM...), write.Key...)
		batch.Put(fullKey, write.Value)
	}
	var heightBytes [8]byte
	binary.LittleEndian.PutUint64(heightBytes[:], height)
	markerKey := append(append([]byte{}, prefixMeta...), []byte("avm/commit/")...)
	markerKey = append(markerKey, heightBytes[:]...)
	markerValue := append(append([]byte{}, blockHash[:]...), writeSetCommitment[:]...)
	batch.Put(markerKey, markerValue)
	return d.db.Write(batch, &opt.WriteOptions{Sync: true})
}

// GetCanonicalHash returns the exact hash stored in the canonical height
// index. Malformed entries are reported as corruption rather than zero-padded.
func (d *DB) GetCanonicalHash(height uint64) (crypto.Hash32, bool, error) {
	value, err := d.get(heightKey(height))
	if err != nil || value == nil {
		return crypto.Hash32{}, false, err
	}
	if len(value) != len(crypto.Hash32{}) {
		return crypto.Hash32{}, false, fmt.Errorf(
			"store: malformed canonical hash at height %d: got %d bytes", height, len(value))
	}
	var hash crypto.Hash32
	copy(hash[:], value)
	return hash, true, nil
}

func avmBatch(writes []AVMWrite) (*leveldb.Batch, error) {
	batch := new(leveldb.Batch)
	for _, write := range writes {
		if len(write.Key) == 0 {
			return nil, fmt.Errorf("store: empty AVM key")
		}
		fullKey := append(append([]byte{}, prefixAVM...), write.Key...)
		if write.Value == nil {
			batch.Delete(fullKey)
		} else {
			batch.Put(fullKey, write.Value)
		}
	}
	return batch, nil
}

// GetRawBlock returns the raw bytes for a block by hash. Returns nil if not found.
func (d *DB) GetRawBlock(hash crypto.Hash32) ([]byte, error) {
	key := append(prefixBlock, hash[:]...)
	return d.get(key)
}

// RepairHeightIndex overwrites the height → hash index entry for height with
// the supplied hash.  Use this to correct a zeroed or missing height-index
// entry that was detected by the startup integrity check; the block data
// (stored under its hash key) is left untouched.
// putSync is used so the write is fsynced before returning — this guarantees
// persistence even if the process is killed immediately after the call.
func (d *DB) RepairHeightIndex(height uint64, hash crypto.Hash32) error {
	return d.putSync(heightKey(height), hash[:])
}

// GetRawBlockByHeight returns the raw bytes for the canonical block at height h.
func (d *DB) GetRawBlockByHeight(height uint64) ([]byte, error) {
	hashBytes, err := d.get(heightKey(height))
	if err != nil || hashBytes == nil {
		return nil, err
	}
	var hash crypto.Hash32
	copy(hash[:], hashBytes)
	return d.GetRawBlock(hash)
}

// StoreTxIdxCompleteHeight records the highest contiguous height covered by
// the tx-index startup scan or backfill. Available transaction bodies through
// this height have t/ entries; the background backfill may advance past an
// unavailable body after warning so it can index later blocks. The marker lets
// a later restart resume without reprocessing the full history.
func (d *DB) StoreTxIdxCompleteHeight(h uint64) error {
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint64(buf, h)
	return d.PutMeta("txidx_complete_height", buf)
}

// LoadTxIdxCompleteHeight returns the highest contiguous block height covered
// by the tx-index scan/backfill. A body skipped by the background backfill is
// considered covered, but cannot have transaction index entries.
// Returns (0, false, nil) when no backfill has run yet (first boot or a
// pre-feature DB); the caller should treat 0 as "nothing indexed yet".
func (d *DB) LoadTxIdxCompleteHeight() (h uint64, found bool, err error) {
	v, err := d.GetMeta("txidx_complete_height")
	if err != nil {
		return 0, false, err
	}
	if v == nil {
		return 0, false, nil
	}
	if len(v) != 8 {
		return 0, false, fmt.Errorf("store: txidx_complete_height metadata corrupted (%d bytes, want 8)", len(v))
	}
	return binary.LittleEndian.Uint64(v), true, nil
}

// StoreSnapshotSaveDuration persists the wall-clock duration (in milliseconds)
// of the most recent successful shutdown snapshot save.  The value survives a
// process restart so checkStartupSnapshotTiming can warn on the next boot when
// the observed save time already approaches the configured TimeoutStopSec —
// before waiting for the next shutdown to discover the problem.
func (d *DB) StoreSnapshotSaveDuration(ms int64) error {
	if ms < 0 {
		return fmt.Errorf("store: snapshot save duration cannot be negative")
	}
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint64(buf, uint64(ms))
	return d.PutMeta("last_snap_save_ms", buf)
}

// LoadSnapshotSaveDuration returns the persisted snapshot save duration in
// milliseconds.  Returns (0, false, nil) when no value has been stored yet
// (e.g. first boot or a pre-feature DB).
func (d *DB) LoadSnapshotSaveDuration() (ms int64, found bool, err error) {
	v, err := d.GetMeta("last_snap_save_ms")
	if err != nil {
		return 0, false, err
	}
	if v == nil {
		return 0, false, nil
	}
	if len(v) != 8 {
		return 0, false, fmt.Errorf("store: last_snap_save_ms metadata corrupted (%d bytes, want 8)", len(v))
	}
	value := binary.LittleEndian.Uint64(v)
	if value > math.MaxInt64 {
		return 0, false, fmt.Errorf("store: snapshot save duration metadata exceeds int64")
	}
	return int64(value), true, nil
}

// StoreSnapshotTimeoutSec persists the effective systemd TimeoutStopSec (in
// seconds) that was in effect when the last shutdown snapshot was taken.
// Storing it alongside the save duration lets the next boot pre-populate
// /api/v1/status with a realistic timeout-ratio even before systemd is
// consulted on the new boot.  A value of 0 means the timeout was unknown.
func (d *DB) StoreSnapshotTimeoutSec(sec float64) error {
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint64(buf, math.Float64bits(sec))
	return d.PutMeta("last_snap_timeout_sec", buf)
}

// LoadSnapshotTimeoutSec returns the persisted effective TimeoutStopSec that
// was active during the last shutdown snapshot save.
// Returns (0, false, nil) when no value has been stored yet (e.g. first boot
// or a pre-feature DB), or (0, true, nil) when the stored value is zero
// (timeout was unknown at save time).
func (d *DB) LoadSnapshotTimeoutSec() (sec float64, found bool, err error) {
	v, err := d.GetMeta("last_snap_timeout_sec")
	if err != nil {
		return 0, false, err
	}
	if v == nil {
		return 0, false, nil
	}
	if len(v) != 8 {
		return 0, false, fmt.Errorf("store: last_snap_timeout_sec metadata corrupted (%d bytes, want 8)", len(v))
	}
	return math.Float64frombits(binary.LittleEndian.Uint64(v)), true, nil
}

// ─── Iteration helpers ────────────────────────────────────────────────────────

// StoreActiveUTXOCount persists the number of currently-active (unspent)
// UTXOs for the snapshot identified by tipHashHex.  Keying by the block hash
// ensures that concurrent goroutines saving snapshots at different heights
// write to separate DB entries and cannot overwrite each other.  The value is
// used by the startup divergence check to compare the snapshot's declared
// active UTXO count against an authoritative count recorded at save time.
func (d *DB) StoreActiveUTXOCount(tipHashHex string, n int) error {
	buf := make([]byte, 8)
	if n < 0 {
		return fmt.Errorf("store: active UTXO count cannot be negative")
	}
	binary.LittleEndian.PutUint64(buf, uint64(n))
	return d.PutMeta("active_utxo_count/"+tipHashHex, buf)
}

// LoadActiveUTXOCount returns the active (unspent) UTXO count that was stored
// for the snapshot identified by tipHashHex.  ok is false when no entry exists
// for this specific hash (e.g. the process crashed before the metadata write,
// or the snapshot pre-dates this feature); the caller should skip the
// divergence check in that case rather than treating zero as a valid count.
func (d *DB) LoadActiveUTXOCount(tipHashHex string) (n int, ok bool, err error) {
	v, err := d.GetMeta("active_utxo_count/" + tipHashHex)
	if err != nil {
		return 0, false, err
	}
	if v == nil {
		return 0, false, nil
	}
	if len(v) != 8 {
		return 0, false, fmt.Errorf("store: active_utxo_count metadata corrupted (got %d bytes, want 8)", len(v))
	}
	value := binary.LittleEndian.Uint64(v)
	if value > math.MaxInt {
		return 0, false, fmt.Errorf("store: active UTXO count metadata exceeds int")
	}
	return int(value), true, nil
}

// IterUTXOs calls fn for every UTXO in the database (for scanning).
func (d *DB) IterUTXOs(fn func(*StoredUTXO) error) error {
	iter := d.db.NewIterator(util.BytesPrefix(prefixUTXO), nil)
	defer iter.Release()
	for iter.Next() {
		var u StoredUTXO
		if err := json.Unmarshal(iter.Value(), &u); err != nil {
			return err
		}
		if err := fn(&u); err != nil {
			return err
		}
	}
	return iter.Error()
}

// IterKeyImages calls fn for every spent key image recorded in the database.
func (d *DB) IterKeyImages(fn func(crypto.KeyImage) error) error {
	iter := d.db.NewIterator(util.BytesPrefix(prefixKeyImage), nil)
	defer iter.Release()
	for iter.Next() {
		key := iter.Key()
		raw := key[len(prefixKeyImage):]
		if len(raw) != 32 {
			continue
		}
		var ki crypto.KeyImage
		copy(ki[:], raw)
		if err := fn(ki); err != nil {
			return err
		}
	}
	return iter.Error()
}

// ─── Tx location index ────────────────────────────────────────────────────────

// TxIdxEntry is the stored location for a transaction hash.
type TxIdxEntry struct {
	Height uint64
	TxIdx  int
}

// PutTxIdx persists the canonical location (block height, tx position) for a
// transaction hash.  Called by storeBlock so that FastForwardWithIndex can
// restore the in-memory tx index at startup without recomputing tx.Hash().
func (d *DB) PutTxIdx(txHash crypto.Hash32, height uint64, txIdx int) error {
	if txIdx < 0 || uint64(txIdx) > math.MaxUint32 {
		return fmt.Errorf("store: transaction index exceeds uint32")
	}
	val := make([]byte, 12)
	binary.BigEndian.PutUint64(val[:8], height)
	binary.BigEndian.PutUint32(val[8:], uint32(txIdx))
	key := append([]byte(nil), prefixTxIdx...)
	key = append(key, txHash[:]...)
	return d.put(key, val)
}

// LoadTxIndex loads all tx-index entries whose block height is >= minHeight.
// Returns (nil, nil) when no entries exist yet (node predates this feature).
func (d *DB) LoadTxIndex(minHeight uint64) (map[crypto.Hash32]TxIdxEntry, error) {
	iter := d.db.NewIterator(util.BytesPrefix(prefixTxIdx), nil)
	defer iter.Release()

	result := make(map[crypto.Hash32]TxIdxEntry)
	prefixLen := len(prefixTxIdx)
	for iter.Next() {
		key := iter.Key()
		if len(key) < prefixLen+32 {
			continue
		}
		val := iter.Value()
		if len(val) < 12 {
			continue
		}
		height := binary.BigEndian.Uint64(val[:8])
		if height < minHeight {
			continue
		}
		txIdx := int(binary.BigEndian.Uint32(val[8:]))
		var hash crypto.Hash32
		copy(hash[:], key[prefixLen:])
		result[hash] = TxIdxEntry{Height: height, TxIdx: txIdx}
	}
	if err := iter.Error(); err != nil {
		return nil, err
	}
	if len(result) == 0 {
		return nil, nil // index not yet populated
	}
	return result, nil
}

// LookupTxIdx returns the persisted location (block height, tx position) for a
// single transaction hash.  Returns (nil, nil) when the hash is not in the
// index (e.g. the block predates the tx-index feature or has been pruned).
// This is the point-lookup complement of LoadTxIndex (which scans a range).
func (d *DB) LookupTxIdx(txHash crypto.Hash32) (*TxIdxEntry, error) {
	key := append(append([]byte{}, prefixTxIdx...), txHash[:]...)
	val, err := d.db.Get(key, nil)
	if err == leveldb.ErrNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("tx index lookup %x: %w", txHash[:4], err)
	}
	if len(val) < 12 {
		return nil, nil
	}
	return &TxIdxEntry{
		Height: binary.BigEndian.Uint64(val[:8]),
		TxIdx:  int(binary.BigEndian.Uint32(val[8:])),
	}, nil
}

// RepairAllHeightIndex scans the b/ block namespace, then sweeps h/<height>
// for every height in [0..tipHeight] and fills in any entry that is absent or
// zeroed.  It deliberately does NOT overwrite an existing non-zero h/ entry:
// b/ can contain multiple bodies that encode the same height (e.g. orphaned
// fork blocks), and without a full canonical-chain traversal we cannot safely
// select among them.  Only absent/zeroed h/ slots — where filling in any
// unambiguous body is strictly better than leaving the slot empty — are repaired.
//
// The b/ key suffix is always the 32-byte block hash; the JSON body contains
// the height (top-level "height" for StoredBlock, or nested "Header"."Height"
// for a serialized core.Block).  If two parseable bodies exist for the same
// height, the slot is treated as ambiguous and skipped even if h/ is absent.
//
// For non-zero h/ entries the function verifies that the body (a) exists and
// (b) encodes the same height as the h/ key.  An entry that fails either check
// is counted as skipped (dangling or mis-height) — it cannot be safely repaired
// from b/ alone.
//
// progress is called with (scanned, tipHeight) every 10 000 heights; pass nil
// to skip.
//
// Returns:
//   - repaired: absent/zeroed h/ entries successfully filled in.
//   - skipped:  heights whose h/ is broken and could not be safely repaired
//     (missing body, ambiguous body, or mis-height body).  A non-zero
//     skipped count means the sweep is incomplete; callers MUST NOT
//     write the height-index sentinel.
//   - err:      first I/O error encountered; the sweep continues past errors.
func (d *DB) RepairAllHeightIndex(tipHeight uint64, progress func(scanned, total uint64)) (repaired uint64, skipped uint64, err error) {
	// heightProbe covers both storage shapes.
	type heightProbe struct {
		Height uint64 `json:"height"`
		Header struct {
			Height uint64 `json:"Height"`
		} `json:"Header"`
	}
	parseBodyHeight := func(data []byte) (uint64, bool) {
		var probe heightProbe
		if jsonErr := json.Unmarshal(data, &probe); jsonErr != nil {
			return 0, false
		}
		h := probe.Height
		if h == 0 {
			h = probe.Header.Height
		}
		return h, true
	}

	// Phase 1: scan b/ and build a height → (hash, ambiguous) map.
	// "ambiguous" is set when two or more parseable bodies both claim the
	// same height — in that case we cannot safely pick one for repair.
	type bEntry struct {
		hash      crypto.Hash32
		ambiguous bool
	}
	// Allocate from retained entries, not a possibly sparse or corrupt tip height.
	byHeight := make(map[uint64]bEntry)
	iter := d.db.NewIterator(util.BytesPrefix(prefixBlock), nil)
	for iter.Next() {
		key := iter.Key()
		if len(key) < len(prefixBlock)+32 {
			continue
		}
		bh, ok := parseBodyHeight(iter.Value())
		if !ok || bh > tipHeight {
			continue
		}
		var hash crypto.Hash32
		copy(hash[:], key[len(prefixBlock):])
		if prev, exists := byHeight[bh]; exists {
			// A second body claims this height — mark ambiguous.
			byHeight[bh] = bEntry{hash: prev.hash, ambiguous: true}
		} else {
			byHeight[bh] = bEntry{hash: hash, ambiguous: false}
		}
	}
	iter.Release()
	if iterErr := iter.Error(); iterErr != nil {
		return 0, 0, fmt.Errorf("repair-height-index: scan block namespace: %w", iterErr)
	}

	// Phase 2: sweep h/<height> for every height in [0..tipHeight].
	var firstErr error
	for h := uint64(0); h <= tipHeight; h++ {
		if progress != nil && h%10000 == 0 {
			progress(h, tipHeight)
		}

		existing, getErr := d.get(heightKey(h))
		if getErr != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("read height key %d: %w", h, getErr)
			}
			continue
		}
		var existingHash crypto.Hash32
		if len(existing) == 32 {
			copy(existingHash[:], existing)
		}

		if existingHash != (crypto.Hash32{}) {
			// h/ has a non-zero entry.  Verify that the referenced body
			// (a) exists and (b) encodes the correct height.  We do NOT
			// replace a non-zero h/ entry: b/ may contain multiple bodies
			// at this height and we cannot determine which is canonical
			// without a full chain traversal.
			bodyKey := append(append([]byte{}, prefixBlock...), existingHash[:]...)
			body, lookErr := d.get(bodyKey)
			if lookErr != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("verify block body at height %d: %w", h, lookErr)
				}
				continue
			}
			if body == nil {
				// Dangling: h/ points to a missing block body.
				skipped++
				continue
			}
			bodyHeight, ok := parseBodyHeight(body)
			if !ok || bodyHeight != h {
				// Body exists but encodes the wrong height — broken.
				skipped++
				continue
			}
			// Non-zero h/ entry with a valid, height-matching body — OK.
			continue
		}

		// h/ is absent or zeroed.  Attempt to fill it in from b/.
		entry, known := byHeight[h]
		if !known {
			// No body in b/ for this height at all — cannot repair.
			skipped++
			continue
		}
		if entry.ambiguous {
			// Two or more bodies claim this height; cannot safely pick one.
			skipped++
			continue
		}
		// Exactly one unambiguous body exists at this height — fill in h/.
		if repErr := d.putSync(heightKey(h), entry.hash[:]); repErr != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("repair height %d: %w", h, repErr)
			}
			continue
		}
		repaired++
	}
	if progress != nil {
		progress(tipHeight, tipHeight)
	}
	return repaired, skipped, firstErr
}

// CheckAllHeightIndex verifies the height index for every height in
// [fromHeight..tipHeight].  Pass fromHeight=0 to check the full chain.  For
// pruned nodes (pruning.mode=light), pass fromHeight = tipHeight-keepBlocks so
// intentionally-deleted block bodies below the pruning boundary are not
// incorrectly counted as corruption.
//
// It scans the h/ range and, for each non-zero hash found there, verifies that
// the corresponding block body exists in the b/ namespace.  Both absent/zeroed
// h/ entries and dangling entries (non-zero h/ pointing at a missing b/ body)
// are counted as broken.
//
// Returns (broken, firstBroken, err); broken==0 means the index is fully
// consistent within [fromHeight..tipHeight].
// firstBroken is the lowest broken height (0 when nothing is broken).
func (d *DB) CheckAllHeightIndex(tipHeight, fromHeight uint64) (broken uint64, firstBroken uint64, err error) {
	if tipHeight == 0 {
		return 0, 0, nil
	}
	if fromHeight > tipHeight {
		fromHeight = tipHeight
	}
	// Phase 1: collect all h/<height> entries in the range and their hashes.
	type heightEntry struct {
		hash  crypto.Hash32
		found bool // false = absent / zeroed
	}
	entries := make(map[uint64]heightEntry)
	startKey := heightKey(fromHeight)
	endKey := heightKey(tipHeight + 1) // exclusive upper bound
	iter := d.db.NewIterator(&util.Range{Start: startKey, Limit: endKey}, nil)
	for iter.Next() {
		key := iter.Key()
		if len(key) < len(prefixHeight)+8 {
			continue
		}
		h := binary.BigEndian.Uint64(key[len(prefixHeight):])
		val := iter.Value()
		var hash crypto.Hash32
		if len(val) == 32 {
			copy(hash[:], val)
		}
		entries[h] = heightEntry{hash: hash, found: true}
	}
	iter.Release()
	if iterErr := iter.Error(); iterErr != nil {
		return 0, 0, fmt.Errorf("check-height-index: scan h/ range: %w", iterErr)
	}

	// Phase 2: for every height in [fromHeight..tipHeight] check that h/ exists,
	// is non-zero, and that the hash resolves to a real b/ body.
	for h := fromHeight; h <= tipHeight; h++ {
		e, found := entries[h]
		if !found || e.hash == (crypto.Hash32{}) {
			// Absent or zeroed h/ entry.
			if broken == 0 {
				firstBroken = h
			}
			broken++
			continue
		}
		// Non-zero h/ entry: verify the block body (a) exists and
		// (b) encodes the same height as the h/ key.  A body that
		// resolves to a different height (swapped index entries, rsync
		// scramble) passes the existence check but is still broken.
		bodyKey := append(append([]byte{}, prefixBlock...), e.hash[:]...)
		body, getErr := d.get(bodyKey)
		if getErr != nil {
			return broken, firstBroken, fmt.Errorf(
				"check-height-index: lookup block body at height %d (hash %x): %w",
				h, e.hash[:4], getErr)
		}
		isBroken := false
		if body == nil {
			// Dangling pointer: h/ points to a missing b/ body.
			isBroken = true
		} else {
			// Body exists — verify height claim.
			var probe struct {
				Height uint64 `json:"height"`
				Header struct {
					Height uint64 `json:"Height"`
				} `json:"Header"`
			}
			if jsonErr := json.Unmarshal(body, &probe); jsonErr != nil {
				// Unparseable body — treat as broken.
				isBroken = true
			} else {
				bodyHeight := probe.Height
				if bodyHeight == 0 {
					bodyHeight = probe.Header.Height
				}
				if bodyHeight != h {
					// Body encodes a different height than h/ claims.
					isBroken = true
				}
			}
		}
		if isBroken {
			if broken == 0 {
				firstBroken = h
			}
			broken++
		}
	}
	return broken, firstBroken, nil
}

// CountMissingHeights returns the number of missing h/ height-index entries in
// the range [1, tipHeight] by iterating the sorted height-prefix keys in one
// pass.  It also returns the lowest missing height (firstMissing = 0 when
// nothing is missing).  This is used by the --check-store bootstrap sanity
// check to detect LevelDB gaps introduced by rsyncing a live database.
func (d *DB) CountMissingHeights(tipHeight uint64) (missing uint64, firstMissing uint64, err error) {
	if tipHeight == 0 {
		return 0, 0, nil
	}
	startKey := heightKey(1)
	endKey := heightKey(tipHeight + 1) // exclusive upper bound
	iter := d.db.NewIterator(&util.Range{Start: startKey, Limit: endKey}, nil)
	defer iter.Release()

	expected := uint64(1)
	for iter.Next() {
		key := iter.Key()
		if len(key) < len(prefixHeight)+8 {
			continue
		}
		h := binary.BigEndian.Uint64(key[len(prefixHeight):])
		// Record each height in [expected, h-1] as missing.
		for ; expected < h; expected++ {
			if missing == 0 {
				firstMissing = expected
			}
			missing++
		}
		expected = h + 1
	}
	// Trailing gap: heights in [expected, tipHeight] are absent.
	for ; expected <= tipHeight; expected++ {
		if missing == 0 {
			firstMissing = expected
		}
		missing++
	}
	err = iter.Error()
	return
}

// ─── Key builders ─────────────────────────────────────────────────────────────

func heightKey(h uint64) []byte {
	key := make([]byte, len(prefixHeight)+8)
	copy(key, prefixHeight)
	binary.BigEndian.PutUint64(key[len(prefixHeight):], h)
	return key
}

func utxoKey(txHash crypto.Hash32, outIdx uint32) []byte {
	key := make([]byte, len(prefixUTXO)+32+4)
	copy(key, prefixUTXO)
	copy(key[len(prefixUTXO):], txHash[:])
	binary.LittleEndian.PutUint32(key[len(prefixUTXO)+32:], outIdx)
	return key
}

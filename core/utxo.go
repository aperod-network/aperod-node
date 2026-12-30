package core

import (
	cryptorand "crypto/rand"
	"fmt"
	"io"
	"sort"
	"sync"

	"github.com/aperod/aperod/crypto"
)

// KeyImageStore is the persistent backend for spent key images.
// Implemented by *store.DB in production; nil in unit tests (all historical
// lookups return false — unspent — which is the correct isolated behavior
// for tests that control their own small key-image set via MarkSpent only).
type KeyImageStore interface {
	IsKeyImageSpent(ki crypto.KeyImage) (bool, error)
	MarkKeyImageSpent(ki crypto.KeyImage) error
	DeleteKeyImage(ki crypto.KeyImage) error
}

// RingMemberStore is the persistent append-only output index used by CLSAG.
// v5 hides the real ring position, so spent outputs cannot be removed from the
// anonymity set. Production resolves and samples members from LevelDB instead
// of retaining the complete chain history in RAM.
type RingMemberStore interface {
	LookupRingMember(pub crypto.Point32) (*UTXO, error)
	SampleRingMembers(count int, exclude map[crypto.Point32]bool) ([]DecoyUTXO, error)
}

// RingMemberFilterStore can exclude retained ring records by canonical output
// identity as well as public key. Output identity is needed for staked records
// reconstructed from legacy payloads that do not carry the one-time public key.
type RingMemberFilterStore interface {
	SampleRingMembersExcluding(count int, exclude map[crypto.Point32]bool, excludeUTXOs map[UTXOKey]bool) ([]DecoyUTXO, error)
}

// compactKeyImageSet stores spent key images using a three-tier design:
//
//  1. recent map[crypto.KeyImage]struct{} — O(1) insert/lookup for key images
//     added during the current session (after the last CompactKeyImages call).
//     Each entry costs ≈150 B due to Go-map bucket overhead.
//
//  2. kiDB KeyImageStore — the persistent LevelDB key-image index (k/ prefix).
//     When kiDB is set (production), historical KIs live on disk rather than
//     in RAM.  At 1.13 M blocks the old sorted-slice approach occupied ≈700 MB
//     of RSS; LevelDB lookups reduce that to near-zero.  CompactKeyImages
//     flushes 'recent' to kiDB and clears the map, bounding in-memory cost to
//     ≤ 100 blocks × ≈20 KIs ≈ 2 000 entries ≈ 300 KB.
//
//  3. sorted []crypto.KeyImage — compact sorted slice used only when kiDB is
//     nil (unit tests).  CompactKeyImages merges 'recent' into 'sorted' so
//     binary-search lookups work in tests without LevelDB.  In production
//     sorted is always empty; the 700 MB baseline is eliminated entirely.
//
// Snapshots serialize only 'recent' entries when kiDB is set (historical KIs
// are in LevelDB and survive restarts on disk).  restoreFromSlice is a no-op
// in production, eliminating phantom-KI bugs: mempool entries in old snapshots
// no longer mark valid UTXOs as permanently spent.
//
// The zero value (nil map, nil kiDB, nil slice) is valid: an empty set.
// Use NewUTXOSet() for tests; NewUTXOSetWithDB(db) for production.
type compactKeyImageSet struct {
	sorted []crypto.KeyImage            // test-only fallback: compact, sorted, O(log n) lookup
	recent map[crypto.KeyImage]struct{} // runtime additions: O(1) insert, no disk I/O
	kiDB   KeyImageStore                // persistent backend; nil in tests
}

// kiLess returns true when a < b in lexicographic byte order.
// Used by toSlice for canonical sorting.
func kiLess(a, b crypto.KeyImage) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// contains reports whether ki has been spent.
// Checks the 'recent' map first (O(1)), then either:
//   - kiDB (production): LevelDB point-lookup, O(log n) on SST files, usually
//     served from OS page cache — sub-millisecond on a warm node.
//   - sorted slice (tests, kiDB==nil): binary search, O(log n) in RAM.
//
// This legacy boolean helper discards storage errors. It must not authorize
// transaction acceptance; consensus callers use lookup and propagate errors.
func (c *compactKeyImageSet) contains(ki crypto.KeyImage) bool {
	spent, _ := c.lookup(ki)
	return spent
}

// lookup preserves storage errors for consensus callers. Unlike contains,
// it must not interpret an unavailable persistent index as an unspent image.
// The caller holds the owning UTXOSet lock.
func (c *compactKeyImageSet) lookup(ki crypto.KeyImage) (bool, error) {
	if c.recent != nil {
		if _, ok := c.recent[ki]; ok {
			return true, nil
		}
	}
	if c.kiDB != nil {
		return c.kiDB.IsKeyImageSpent(ki)
	}
	// Fallback for nil kiDB (unit tests): binary search on sorted slice.
	idx := sort.Search(len(c.sorted), func(i int) bool {
		return !kiLess(c.sorted[i], ki)
	})
	return idx < len(c.sorted) && c.sorted[idx] == ki, nil
}

// insert records ki as spent.  New entries go into the 'recent' map (O(1))
// and are flushed to kiDB by the next CompactKeyImages call.
// No-op if already present in either tier.
func (c *compactKeyImageSet) insert(ki crypto.KeyImage) {
	if c.contains(ki) {
		return
	}
	if c.recent == nil {
		c.recent = make(map[crypto.KeyImage]struct{})
	}
	c.recent[ki] = struct{}{}
}

// remove deletes ki from all tiers.  No-op if absent.
func (c *compactKeyImageSet) remove(ki crypto.KeyImage) {
	if c.recent != nil {
		delete(c.recent, ki)
	}
	if c.kiDB != nil {
		_ = c.kiDB.DeleteKeyImage(ki)
		return
	}
	// Fallback for nil kiDB (unit tests): remove from sorted slice.
	idx := sort.Search(len(c.sorted), func(i int) bool {
		return !kiLess(c.sorted[i], ki)
	})
	if idx < len(c.sorted) && c.sorted[idx] == ki {
		c.sorted = append(c.sorted[:idx], c.sorted[idx+1:]...)
	}
}

// length returns the total number of stored key images across all tiers.
// In production (kiDB set) sorted is always empty, so len(sorted)==0.
// In tests (kiDB nil) sorted holds compacted entries; len(sorted)+len(recent)
// gives the same total the old two-tier design reported.
func (c *compactKeyImageSet) length() int { return len(c.sorted) + len(c.recent) }

// toSlice returns a sorted copy of all key images.
// In production (kiDB set): returns only 'recent' entries; historical KIs
// are in kiDB (LevelDB) and excluded — they survive restarts on disk.
// In tests (kiDB nil): merges sorted+recent for a complete set, matching the
// old behavior expected by snapshot-round-trip tests.
func (c *compactKeyImageSet) toSlice() []crypto.KeyImage {
	total := len(c.sorted) + len(c.recent)
	if total == 0 {
		return nil
	}
	out := make([]crypto.KeyImage, len(c.sorted), total)
	copy(out, c.sorted)
	for ki := range c.recent {
		out = append(out, ki)
	}
	sort.Slice(out, func(i, j int) bool { return kiLess(out[i], out[j]) })
	return out
}

// restoreFromSlice is intentionally a no-op in the LevelDB-backed design.
// Historical key images are read from kiDB on demand rather than pre-loaded
// into RAM.  The parameter is accepted for snapshot-format compatibility:
// old snapshots carry a KeyImages field whose contents are ignored because
// kiDB already holds the authoritative persistent state.
//
// This eliminates the ≈700 MB RAM cost of the old sorted-slice that was
// populated from this call on every startup, and eliminates phantom-KI bugs:
// mempool key images that appeared in old snapshots would mark valid UTXOs as
// spent; ignoring the field means kiDB (confirmed on-chain only) is the sole
// source of truth.
func (c *compactKeyImageSet) restoreFromSlice(_ []crypto.KeyImage) {
	c.recent = nil // discard any stale session state; start fresh
}

// DecoyUTXO is a stripped UTXO descriptor used as a ring decoy in Phase 2.
// Only the public-key and commitment fields are needed to build a ring member.
type DecoyUTXO struct {
	OneTimePub   crypto.Point32
	AmountCommit crypto.Commitment
}

// UTXO represents an unspent transaction output.
type UTXO struct {
	// TxHash is the hash of the transaction that created this UTXO.
	TxHash crypto.Hash32
	// OutputIndex is the position of this output within the transaction.
	OutputIndex uint32
	// OneTimePub is the stealth one-time public key for this UTXO.
	OneTimePub crypto.Point32
	// TxPubKey is the ephemeral public key for ECDH (stealth scanning).
	TxPubKey crypto.Point32
	// AmountCommit is the Pedersen commitment hiding the amount.
	AmountCommit crypto.Commitment
	// EncAmount is the 8-byte encrypted amount (for owner's scanning).
	EncAmount [8]byte
	// BlockHeight is where this UTXO was created.
	BlockHeight uint64
	// ProtocolLocked marks consensus-created outputs which are deliberately
	// retained in the UTXO record but excluded from every spend/ring index.
	ProtocolLocked bool `json:"protocol_locked,omitempty"`
}

func isProtocolLockedUTXO(u *UTXO) bool { return u != nil && u.ProtocolLocked }

// UTXOKey uniquely identifies a UTXO in the set.
type UTXOKey struct {
	TxHash      crypto.Hash32
	OutputIndex uint32
}

// maxSpentDecoys is the maximum number of entries kept in the spentPubKeys
// ring-decoy pool.  Once this limit is reached, new entries are silently
// dropped (the pool already has enough decoys; dropping older ones has no
// security impact because spent outputs cannot be double-spent regardless).
// This cap prevents unbounded memory growth on long-running chains.
//
// Lowered from 50 000 → 10 000 to reduce post-snapshot RSS: each entry holds
// a full *UTXO struct (~148 B) plus ~150 B of Go map bucket overhead, so
// 10 000 entries ≈ 3 MB vs 15 MB for 50 000.  10 000 decoys already provides
// more than enough ring privacy on a PoA chain.
//
// Exposed as a var (not const) so that regression tests can temporarily lower
// the cap without needing to pre-fill 10 000 entries.
var maxSpentDecoys = 10_000

// maxRollbackDepth is the number of recent block heights kept in the rollback
// journal.  Any chain reorganization deeper than this cannot be reversed in
// memory.  On a PoA chain such deep reorgs are operationally impossible.
const maxRollbackDepth = 256

// rollbackEntry records one spent UTXO for the per-block rollback journal.
// It is kept independent of the capped spentPubKeys decoy pool so that
// RollbackBlock can always restore a UTXO even when the decoy pool was
// already at capacity when ApplyBlock ran.
type rollbackEntry struct {
	ringMember crypto.Point32 // key that was deleted from byPubKey
	utxo       *UTXO          // full data needed to restore both indexes
}

// UTXOSet is an in-memory UTXO set backed by the persistent store.
// In production, reads/writes go through store.UTXOStore (LevelDB).
type UTXOSet struct {
	mu              sync.RWMutex
	utxos           map[UTXOKey]*UTXO
	keyImages       compactKeyImageSet         // spent key images — compact sorted slice (32 B/entry vs ~150 B map)
	byPubKey        map[crypto.Point32]*UTXO   // ACTIVE (unspent) UTXOs by OneTimePub for C-0 check
	stakedUTXOs     map[UTXOKey]*UTXO          // UTXOs burned for staking (C-1 fix) — stores data for rollback
	spentPubKeys    map[crypto.Point32]*UTXO   // Phase 2: spent UTXOs removed from byPubKey; used as safe ring decoys
	rollbackJournal map[uint64][]rollbackEntry // height → UTXOs spent at that height (for RollbackBlock)
	ringMembers     RingMemberStore

	// OnUTXOSpent, when non-nil, is called from ApplyBlock each time the
	// real spending input for a ring transaction is identified and removed
	// from the active UTXO set.  main.go wires this to db.MarkUTXOSpent so
	// the persistent su/ index stays current during both the startup block
	// scan and live block acceptance.  Tests leave it nil.
	OnUTXOSpent func(txHash crypto.Hash32, outIdx uint32)
	// OnUTXORestored, when non-nil, is called when RollbackBlock restores an
	// input to the active set.  Production wires this to the inverse su/ index
	// operation so a failed block cannot leave a durable false-spent marker.
	OnUTXORestored func(txHash crypto.Hash32, outIdx uint32) error
	// OnUTXODeleted removes outputs created by a rolled-back block from the
	// persistent output and ring-member indexes.
	OnUTXODeleted func(txHash crypto.Hash32, outIdx uint32) error
}

// NewUTXOSet creates an empty in-memory UTXO set with no persistent
// key-image backend.  IsSpent lookups check only the 'recent' map; all
// historical lookups return false.  Suitable for unit tests that populate
// the set via MarkSpent directly.  Production code should use NewUTXOSetWithDB.
func NewUTXOSet() *UTXOSet {
	return &UTXOSet{
		utxos:           make(map[UTXOKey]*UTXO),
		byPubKey:        make(map[crypto.Point32]*UTXO),
		stakedUTXOs:     make(map[UTXOKey]*UTXO),
		spentPubKeys:    make(map[crypto.Point32]*UTXO),
		rollbackJournal: make(map[uint64][]rollbackEntry),
		// keyImages zero value (nil map, nil kiDB) is a valid empty set.
	}
}

// NewUTXOSetWithDB creates an in-memory UTXO set backed by a persistent
// key-image store (kiDB).  Historical spent key-image lookups (IsSpent) go
// directly to kiDB (LevelDB) instead of loading the entire key-image set
// into RAM, eliminating the ≈700 MB baseline and the ≈768 KB/h growth rate
// that the old sorted-slice design caused at production chain heights.
func NewUTXOSetWithDB(kiDB KeyImageStore) *UTXOSet {
	s := NewUTXOSet()
	s.keyImages.kiDB = kiDB
	if ringMembers, ok := kiDB.(RingMemberStore); ok {
		s.ringMembers = ringMembers
	}
	return s
}

// Add inserts a new UTXO into the set.
func (s *UTXOSet) Add(u *UTXO) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Store an owned record. Snapshot views may retain pointers after this lock
	// is released, so caller-owned block/restore data must not be able to mutate
	// a live record behind the set's back.
	u = cloneUTXO(u)
	key := UTXOKey{TxHash: u.TxHash, OutputIndex: u.OutputIndex}
	s.utxos[key] = u
	// Guardian outputs are retained for audit/rollback but are permanently
	// locked and therefore must never become spendable or ring members.
	if !isProtocolLockedUTXO(u) {
		s.byPubKey[u.OneTimePub] = u
	}
}

func cloneUTXO(u *UTXO) *UTXO {
	if u == nil {
		return nil
	}
	cp := *u
	return &cp
}

// replaceUTXOReferenceLocked swaps an immutable UTXO record everywhere the
// set currently references it. The caller must hold s.mu.
func (s *UTXOSet) replaceUTXOReferenceLocked(old, replacement *UTXO) {
	if old == nil || replacement == nil {
		return
	}
	key := UTXOKey{TxHash: old.TxHash, OutputIndex: old.OutputIndex}
	active := s.utxos[key] == old
	staked := s.stakedUTXOs[key] == old
	spentDecoy := s.spentPubKeys[old.OneTimePub] == old

	if active {
		s.utxos[key] = replacement
	}
	if staked {
		s.stakedUTXOs[key] = replacement
	}
	if s.byPubKey[old.OneTimePub] == old {
		delete(s.byPubKey, old.OneTimePub)
		if active && !isProtocolLockedUTXO(replacement) {
			s.byPubKey[replacement.OneTimePub] = replacement
		}
	}
	if spentDecoy {
		delete(s.spentPubKeys, old.OneTimePub)
		if !isProtocolLockedUTXO(replacement) {
			s.spentPubKeys[replacement.OneTimePub] = replacement
		}
	}
	for height, entries := range s.rollbackJournal {
		for i := range entries {
			if entries[i].utxo == old {
				entries[i].utxo = replacement
			}
		}
		s.rollbackJournal[height] = entries
	}
}

// Get retrieves a copy of a UTXO by its key. Returns nil if not found.
func (s *UTXOSet) Get(txHash crypto.Hash32, outIdx uint32) *UTXO {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneUTXO(s.utxos[UTXOKey{TxHash: txHash, OutputIndex: outIdx}])
}

// GetStaked retrieves a copy of an exact collateral output without making it
// spendable or eligible as a ring member.
func (s *UTXOSet) GetStaked(txHash crypto.Hash32, outIdx uint32) *UTXO {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneUTXO(s.stakedUTXOs[UTXOKey{TxHash: txHash, OutputIndex: outIdx}])
}

// GetByPubKey looks up a copy of a UTXO by its stealth one-time public key.
// Used by TxVerifier to bind ring member AmountCommits to actual on-chain
// UTXO commitments (C-0 fix: prevents attacker-supplied fake commitments).
func (s *UTXOSet) GetByPubKey(pub crypto.Point32) *UTXO {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneUTXO(s.byPubKey[pub])
}

// GetRingMember returns an active output or a retained spent output suitable
// only as an anonymity-set member. v5 must accept spent decoys because its real
// member is intentionally undisclosed; key images, not UTXO deletion, prevent
// double spending.
func (s *UTXOSet) GetRingMember(pub crypto.Point32) *UTXO {
	u, _ := s.LookupRingMember(pub)
	return u
}

// LookupRingMember returns an active output or retained spent output suitable
// for ring membership. Unlike GetRingMember, it propagates persistent-index
// failures so consensus preflights can fail closed.
func (s *UTXOSet) LookupRingMember(pub crypto.Point32) (*UTXO, error) {
	s.mu.RLock()
	if u := s.byPubKey[pub]; u != nil && !isProtocolLockedUTXO(u) {
		result := cloneUTXO(u)
		s.mu.RUnlock()
		return result, nil
	}
	if u := s.spentPubKeys[pub]; u != nil && !isProtocolLockedUTXO(u) {
		result := cloneUTXO(u)
		s.mu.RUnlock()
		return result, nil
	}
	store := s.ringMembers
	s.mu.RUnlock()
	if store == nil {
		return nil, nil
	}
	u, err := store.LookupRingMember(pub)
	if err != nil {
		return nil, fmt.Errorf("lookup persistent ring member: %w", err)
	}
	if isProtocolLockedUTXO(u) {
		return nil, nil
	}
	return cloneUTXO(u), nil
}

// ClearKeyImages resets the in-memory 'recent' key-image map to empty.
// Used by --rebuild-key-images to discard stale session state before a clean
// rebuild from authoritative on-chain block data.  With the LevelDB-backed
// design only the 'recent' map is cleared here; the caller (rebuildKeyImagesFromBlocks)
// separately purges and rebuilds the persistent k/ index in kiDB.
func (s *UTXOSet) ClearKeyImages() {
	s.mu.Lock()
	defer s.mu.Unlock()
	kiDB := s.keyImages.kiDB
	s.keyImages = compactKeyImageSet{kiDB: kiDB}
}

// PatchAmountCommit corrects a stale AmountCommit for a UTXO identified by its
// OneTimePub.  This is called by the API server's Fallback-4 path when it
// discovers that the snapshot-restored AmountCommit differs from the
// authoritative value read from the raw block on disk (possible after an OOM
// kill where the snapshot was saved with partially-written data).
//
// Updating byPubKey here ensures that the subsequent VerifyTx C-0 check finds
// the correct AmountCommit and does not reject an otherwise-valid spend.
// Both byPubKey and utxos store the same *UTXO pointer, so one write heals both.
func (s *UTXOSet) PatchAmountCommit(oneTimePub crypto.Point32, correct crypto.Commitment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.byPubKey[oneTimePub]; u != nil {
		repaired := cloneUTXO(u)
		repaired.AmountCommit = correct
		s.replaceUTXOReferenceLocked(u, repaired)
	}
}

// PatchStakedAmountCommit corrects a stale AmountCommit for a staked UTXO
// identified by (txHash, outputIndex).  Staked UTXOs are not indexed by
// OneTimePub (they are absent from byPubKey once burned for staking), so a
// separate patch path is required.
//
// Called by the OOM-window startup validation (validateAmountCommitsFromBlocks)
// to fix commitments that were captured in the snapshot while the in-memory
// state was partially corrupted, where the corruption also propagated to the
// u/ disk store making ReconcileWithStore's first pass insufficient.
func (s *UTXOSet) PatchStakedAmountCommit(txHash crypto.Hash32, outIdx uint32, correct crypto.Commitment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := UTXOKey{TxHash: txHash, OutputIndex: outIdx}
	if u := s.stakedUTXOs[k]; u != nil {
		repaired := cloneUTXO(u)
		repaired.AmountCommit = correct
		s.replaceUTXOReferenceLocked(u, repaired)
	}
}

// Remove deletes a UTXO from the set (called when it is spent).
func (s *UTXOSet) Remove(txHash crypto.Hash32, outIdx uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := UTXOKey{TxHash: txHash, OutputIndex: outIdx}
	if u, ok := s.utxos[k]; ok {
		delete(s.byPubKey, u.OneTimePub)
	}
	delete(s.utxos, k)
}

// MarkSpent records a Key Image as spent.
// The key image is normalised to its prime-order subgroup representative before
// storage so that torsion variants (ki + T) map to the same entry.
func (s *UTXOSet) MarkSpent(ki crypto.KeyImage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	canonical, err := crypto.CanonicalKeyImage(ki)
	if err != nil {
		// Malformed / non-prime-order point: store raw as a best-effort guard.
		// ApplyBlock uses the same fallback for validated inputs; keeping the
		// two paths consistent prevents lookup misses for test-injected images.
		s.keyImages.insert(ki)
		return
	}
	s.keyImages.insert(canonical)
}

// IsSpent returns true if the Key Image has already been used.
// Normalises to the canonical representative before lookup so that any
// torsion variant of a spent key image is correctly detected as spent.
// This legacy boolean API cannot report unavailable storage. Consensus and
// monetary authorization must use an error-returning lookup instead.
func (s *UTXOSet) IsSpent(ki crypto.KeyImage) bool {
	spent, _ := s.lookupSpentKeyImage(ki)
	return spent
}

// lookupSpentKeyImage preserves the legacy normalization/fallback and check
// ordering while exposing storage failures. Malformed-point rejection still
// belongs to the cryptographic validator; a failed disk read is never unspent.
func (s *UTXOSet) lookupSpentKeyImage(ki crypto.KeyImage) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	canonical, err := crypto.CanonicalKeyImage(ki)
	if err != nil {
		// Mirror the MarkSpent fallback: look up the raw key image so that
		// test-injected (non-canonical) images are still detected as spent.
		return s.keyImages.lookup(ki)
	}
	return s.keyImages.lookup(canonical)
}

// HasSpentKeyImage returns whether a canonical key image is spent and
// propagates persistent-index errors. Consensus callers must use this method
// instead of IsSpent when a storage read failure must reject the transaction.
func (s *UTXOSet) HasSpentKeyImage(ki crypto.KeyImage) (bool, error) {
	canonical, err := crypto.CanonicalKeyImage(ki)
	if err != nil {
		return false, fmt.Errorf("invalid key image: %w", err)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keyImages.lookup(canonical)
}

// ClearPhantomSpent removes a key image from the persistent spent set after an
// authoritative confirmed-chain scan proves that it never appeared in a
// transaction input. If the image was added to the current session's recent
// set while that scan was running, it is preserved and cleared is false.
func (s *UTXOSet) ClearPhantomSpent(ki crypto.KeyImage) (cleared bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	canonical, err := crypto.CanonicalKeyImage(ki)
	if err == nil {
		ki = canonical
	}
	if _, recentlySpent := s.keyImages.recent[ki]; recentlySpent {
		return false, nil
	}
	if s.keyImages.kiDB != nil {
		if err := s.keyImages.kiDB.DeleteKeyImage(ki); err != nil {
			return false, err
		}
		return true, nil
	}
	s.keyImages.remove(ki)
	return true, nil
}

// ApplyBlock updates the UTXO set by processing all transactions in a block.
// Inputs are removed (key images marked spent), outputs are added.
//
// The operation is transactional: a two-pass approach ensures that the UTXO
// set is never partially mutated on rejection.
//
//	Pass 1 — pre-validation (read-only, whole-block lock held):
//	  • Check every input key image for historical or within-block double-spend.
//	  • Resolve every non-coinbase/non-stake input to an active UTXO whose
//	    commitment matches the input (the v4 RealIndex is authoritative).
//	  • Reserve each resolved UTXO for the whole block to prevent two distinct
//	    key images from consuming the same output.
//	  • If any check fails the function returns an error and the set is unchanged.
//
//	Pass 2 — apply (write, same lock held throughout):
//	  • Mark key images spent and add outputs.  Cannot fail after pass 1.
//
// Holding the lock across both passes prevents a concurrent goroutine from
// sneaking in a conflicting key image between validation and application.
func (s *UTXOSet) ApplyBlock(block *Block) error {
	if block == nil {
		return fmt.Errorf("cannot apply nil block")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// Pass 1: validate all inputs without any state mutation.
	seen := make(map[crypto.KeyImage]int) // ki → first tx index (for error reporting)
	consumed := make(map[UTXOKey]int)     // UTXO identity → first tx index
	for txIdx, tx := range block.Txs {
		if tx.IsStake() && len(tx.Extra) == StakePayloadSizeV4 {
			_, _, _, _, _, _, _, keyImage, _, err := DecodeStakeExtraV4(tx.Extra)
			if err != nil {
				return fmt.Errorf("block %d tx[%d]: decode stake key image: %w",
					block.Header.Height, txIdx, err)
			}
			canonical, err := crypto.CanonicalKeyImage(keyImage)
			if err != nil {
				return fmt.Errorf("block %d tx[%d]: invalid stake key image: %w",
					block.Header.Height, txIdx, err)
			}
			spent, lookupErr := s.keyImages.lookup(canonical)
			if lookupErr != nil {
				return fmt.Errorf("block %d tx[%d]: read stake key image: %w",
					block.Header.Height, txIdx, lookupErr)
			}
			if spent {
				return fmt.Errorf("stake key image %x is already spent at block %d",
					keyImage[:8], block.Header.Height)
			}
			if firstIdx, duplicate := seen[canonical]; duplicate {
				return fmt.Errorf("key image %x reused by tx[%d] and stake tx[%d] in block %d",
					keyImage[:8], firstIdx, txIdx, block.Header.Height)
			}
			seen[canonical] = txIdx
			continue
		}
		if tx.IsCoinbase() || tx.IsStake() || tx.IsStakeSlashSettlement() ||
			tx.IsStakeSlashSettlementV2() {
			continue
		}
		for inputIdx, inp := range tx.Inputs {
			if tx.Version == TxVersionCommitmentBinding && int(inp.RealIndex) >= len(inp.Ring) {
				return fmt.Errorf("block %d tx[%d]: v4 real index %d out of range",
					block.Header.Height, txIdx, inp.RealIndex)
			}
			canonical, cerr := crypto.CanonicalKeyImage(inp.KeyImage)
			if cerr != nil {
				return fmt.Errorf("block %d tx[%d]: invalid key image: %w",
					block.Header.Height, txIdx, cerr)
			}
			spent, lookupErr := s.keyImages.lookup(canonical)
			if lookupErr != nil {
				return fmt.Errorf("block %d tx[%d] input[%d]: read key image: %w",
					block.Header.Height, txIdx, inputIdx, lookupErr)
			}
			if spent {
				return fmt.Errorf("double-spend detected: key image %x in block %d (historical)",
					inp.KeyImage[:8], block.Header.Height)
			}
			if firstIdx, dup := seen[canonical]; dup {
				return fmt.Errorf("double-spend detected: key image %x in block %d (within-block: tx[%d] and tx[%d])",
					inp.KeyImage[:8], block.Header.Height, firstIdx, txIdx)
			}
			seen[canonical] = txIdx
			if tx.UsesCLSAG() {
				// A CLSAG hides its real position.  It is consequently unsafe to
				// resolve or remove any ring member here; cryptographic verification
				// binds all supplied key/commitment pairs and the KI is the sole
				// spentness identifier.
				continue
			}

			var resolved *UTXO
			if tx.Version == TxVersionCommitmentBinding {
				resolved = s.byPubKey[inp.Ring[int(inp.RealIndex)]]
				if resolved == nil {
					return fmt.Errorf("block %d tx[%d] input[%d]: v4 real member is not an active UTXO",
						block.Header.Height, txIdx, inputIdx)
				}
				if resolved.AmountCommit != inp.AmountCommit {
					return fmt.Errorf("block %d tx[%d] input[%d]: v4 real member commitment mismatch",
						block.Header.Height, txIdx, inputIdx)
				}
			} else {
				var alreadyReserved *UTXO
				for _, member := range inp.Ring {
					if candidate := s.byPubKey[member]; candidate != nil &&
						candidate.AmountCommit == inp.AmountCommit {
						key := UTXOKey{TxHash: candidate.TxHash, OutputIndex: candidate.OutputIndex}
						if _, duplicate := consumed[key]; duplicate {
							alreadyReserved = candidate
							continue
						}
						resolved = candidate
						break
					}
				}
				if resolved == nil {
					if alreadyReserved != nil {
						key := UTXOKey{TxHash: alreadyReserved.TxHash, OutputIndex: alreadyReserved.OutputIndex}
						return fmt.Errorf("block %d tx[%d] input[%d]: UTXO %x:%d already consumed within block",
							block.Header.Height, txIdx, inputIdx, key.TxHash[:8], key.OutputIndex)
					}
					return fmt.Errorf("block %d tx[%d] input[%d]: no active ring member has matching commitment",
						block.Header.Height, txIdx, inputIdx)
				}
			}

			key := UTXOKey{TxHash: resolved.TxHash, OutputIndex: resolved.OutputIndex}
			if firstIdx, duplicate := consumed[key]; duplicate {
				return fmt.Errorf("block %d tx[%d] input[%d]: UTXO %x:%d already consumed by tx[%d]",
					block.Header.Height, txIdx, inputIdx, key.TxHash[:8], key.OutputIndex, firstIdx)
			}
			consumed[key] = txIdx
		}
	}

	// Pass 2: apply state changes — cannot fail after pass 1 succeeded.
	s.applyTxsLocked(block)
	return nil
}

// ReplayBlockKnownSpends applies a canonical block during the startup replay
// scan when the spent key-image set was pre-loaded from the persistent index
// (KiFromIndex=true in scan.go).  In that situation ApplyBlock's pass-1
// double-spend check fires for every spending block — the key image is already
// marked spent — so the whole block would be rejected: its outputs never enter
// the active set, the spent ring member stays wrongly active in byPubKey, and
// the spentPubKeys pool (Phase 2 ring decoys) is never rebuilt, silently
// degrading ring privacy to Phase 1 after every fast-path restart.
//
// This method runs ApplyBlock's pass-2 state transition only.  Skipping pass 1
// is safe here because the replayed blocks come from the local canonical chain
// and were fully validated (including double-spend checks) when first accepted.
// keyImages.insert is idempotent, so re-inserting pre-loaded images is a no-op.
func (s *UTXOSet) ReplayBlockKnownSpends(block *Block) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.applyTxsLocked(block)
}

// applyTxsLocked is ApplyBlock's pass 2: marks inputs spent, moves the real
// spent UTXO from byPubKey to spentPubKeys, records the rollback journal, and
// adds outputs.  Caller must hold s.mu.
func (s *UTXOSet) applyTxsLocked(block *Block) {
	for _, tx := range block.Txs {
		txHash := tx.Hash()
		// Mark inputs spent and move the real spent UTXO from byPubKey to
		// spentPubKeys.  Phase 2 transactions sample decoys from spentPubKeys
		// (historical spent UTXOs absent from byPubKey); C-0 skips absent members
		// exactly as it skips Phase 1 random keys, while still binding the
		// commitment check to the REAL (unspent) input that IS in byPubKey.
		//
		// Identification: in a validated transaction the C-0 invariant guarantees
		// exactly one ring member in byPubKey has AmountCommit == inp.AmountCommit
		// (the real spent UTXO).  We find it, remove it from the primary utxos
		// index (critical for memory: prevents unbounded growth of s.utxos),
		// move it to spentPubKeys (capped ring-decoy pool), and break.
		for _, inp := range tx.Inputs {
			if canonical, cerr := crypto.CanonicalKeyImage(inp.KeyImage); cerr == nil {
				s.keyImages.insert(canonical)
			} else {
				s.keyImages.insert(inp.KeyImage) // fallback: store raw (already validated)
			}
			if tx.UsesCLSAG() {
				// Preserve every member as a future decoy.  Removing one would
				// disclose the real index during state transition.
				// TODO: v5's hidden real index requires a future accumulator or
				// pruning design; active in-memory UTXOs cannot be deleted safely.
				continue
			}
			for _, member := range stateTransitionRingMembers(tx, inp) {
				if utxo, ok := s.byPubKey[member]; ok {
					if utxo.AmountCommit == inp.AmountCommit {
						delete(s.byPubKey, member)
						// Remove from the primary utxos index so that spent UTXOs do not
						// accumulate in memory indefinitely.  This is the critical fix for
						// OOM kills during normal operation: without this delete, s.utxos
						// grows proportionally to the total number of outputs ever created
						// rather than only the currently-unspent set.
						delete(s.utxos, UTXOKey{TxHash: utxo.TxHash, OutputIndex: utxo.OutputIndex})
						// Notify the persistent su/ index so future restarts can use
						// IterActiveUTXOs instead of a full block scan.  Nil in tests.
						if s.OnUTXOSpent != nil {
							s.OnUTXOSpent(utxo.TxHash, utxo.OutputIndex)
						}
						// Always record in the rollback journal, independent of the decoy
						// pool cap.  RollbackBlock reads from here, not from spentPubKeys,
						// so that a UTXO spent when the decoy pool is full can still be
						// restored on a chain reorganization.
						s.rollbackJournal[block.Header.Height] = append(
							s.rollbackJournal[block.Header.Height],
							rollbackEntry{ringMember: member, utxo: utxo},
						)
						// Prune the journal once it exceeds maxRollbackDepth distinct
						// heights, evicting the oldest entry to keep memory bounded.
						if len(s.rollbackJournal) > maxRollbackDepth {
							var oldest = ^uint64(0)
							for h := range s.rollbackJournal {
								if h < oldest {
									oldest = h
								}
							}
							delete(s.rollbackJournal, oldest)
						}
						// Conditionally add to the ring-decoy pool (capped).
						if len(s.spentPubKeys) < maxSpentDecoys {
							s.spentPubKeys[member] = utxo
						}
						break // exactly one match expected (Pedersen commitments are binding)
					}
				}
			}
		}
		if tx.IsStake() && len(tx.Extra) == StakePayloadSizeV4 {
			_, _, _, _, _, _, _, keyImage, _, err := DecodeStakeExtraV4(tx.Extra)
			if err == nil {
				if canonical, canonicalErr := crypto.CanonicalKeyImage(keyImage); canonicalErr == nil {
					s.keyImages.insert(canonical)
				}
			}
		}
		// Add outputs to both primary index and the byPubKey ring-member index.
		// byPubKey must be populated here so that TxVerifier.VerifyTx (C-0 full
		// check) can look up ring members created in any historical block after a
		// node restart.  Without this, the startup UTXO replay scan via ApplyBlock
		// would leave byPubKey empty and reject every legitimate RingCT transaction.
		for i, out := range tx.Outputs {
			key := UTXOKey{TxHash: txHash, OutputIndex: uint32(i)}
			u := &UTXO{
				TxHash:         txHash,
				OutputIndex:    uint32(i),
				OneTimePub:     out.OneTimePub,
				TxPubKey:       out.TxPubKey,
				AmountCommit:   out.AmountCommit,
				EncAmount:      out.EncAmount,
				BlockHeight:    block.Header.Height,
				ProtocolLocked: tx.IsGuardianFund(),
			}
			s.utxos[key] = u
			if !u.ProtocolLocked {
				s.byPubKey[out.OneTimePub] = u
			}
		}
	}
}

// RollbackBlock reverses ApplyBlock for chain reorganization or failed block
// acceptance.  Removes all outputs added by this block and un-marks all key
// images spent by its inputs, restoring the UTXO set to the state before the
// block was applied.
//
// Spent UTXO data is sourced from the rollback journal (populated by ApplyBlock
// independently of the capped spentPubKeys decoy pool) so that restoration
// works correctly even when the decoy pool was full at apply time.  As a safety
// net, any input whose journal entry is missing (e.g. journal pruned for a
// deep reorg beyond maxRollbackDepth) is also looked up in spentPubKeys.
//
// When OnUTXORestored is configured, the persistent spent-UTXO index is rolled
// back in lockstep with the in-memory state.
func (s *UTXOSet) RollbackBlock(block *Block) error {
	s.mu.Lock()

	height := block.Header.Height
	restoredKeys := make([]UTXOKey, 0, len(s.rollbackJournal[height]))
	deletedKeys := make([]UTXOKey, 0)

	// ── Step 1: restore spent inputs from the rollback journal ───────────────
	// Build a set of ring members restored from the journal so we can skip
	// the spentPubKeys fallback for those that were already handled.
	journalRestored := make(map[crypto.Point32]struct{})
	for _, entry := range s.rollbackJournal[height] {
		s.utxos[UTXOKey{TxHash: entry.utxo.TxHash, OutputIndex: entry.utxo.OutputIndex}] = entry.utxo
		s.byPubKey[entry.ringMember] = entry.utxo
		restoredKeys = append(restoredKeys, UTXOKey{
			TxHash: entry.utxo.TxHash, OutputIndex: entry.utxo.OutputIndex,
		})
		// Remove from decoy pool — the UTXO is unspent again after rollback.
		delete(s.spentPubKeys, entry.ringMember)
		journalRestored[entry.ringMember] = struct{}{}
	}
	delete(s.rollbackJournal, height)

	// ── Step 2: per-transaction cleanup ──────────────────────────────────────
	for _, tx := range block.Txs {
		txHash := tx.Hash()
		// Remove outputs that this block created — both from the primary index
		// and from byPubKey.  These UTXOs never made it onto a canonical chain,
		// so they must not remain as usable ring decoys after rollback.
		for i, out := range tx.Outputs {
			key := UTXOKey{TxHash: txHash, OutputIndex: uint32(i)}
			delete(s.utxos, key)
			delete(s.stakedUTXOs, key)
			delete(s.byPubKey, out.OneTimePub)
			deletedKeys = append(deletedKeys, key)
		}
		for _, inp := range tx.Inputs {
			// Un-mark key images using the canonical form that ApplyBlock stored.
			if canonical, cerr := crypto.CanonicalKeyImage(inp.KeyImage); cerr == nil {
				s.keyImages.remove(canonical)
			} else {
				s.keyImages.remove(inp.KeyImage) // fallback: remove raw
			}
			// Safety-net fallback: if the journal was pruned (reorg deeper than
			// maxRollbackDepth) try spentPubKeys as a last resort.
			for _, member := range stateTransitionRingMembers(tx, inp) {
				if _, alreadyRestored := journalRestored[member]; alreadyRestored {
					break
				}
				if utxo, ok := s.spentPubKeys[member]; ok {
					if utxo.AmountCommit == inp.AmountCommit {
						delete(s.spentPubKeys, member)
						s.byPubKey[member] = utxo
						s.utxos[UTXOKey{TxHash: utxo.TxHash, OutputIndex: utxo.OutputIndex}] = utxo
						restoredKeys = append(restoredKeys, UTXOKey{
							TxHash: utxo.TxHash, OutputIndex: utxo.OutputIndex,
						})
						break
					}
				}
			}
		}
		if tx.IsStake() && len(tx.Extra) == StakePayloadSizeV4 {
			_, _, _, _, _, _, _, keyImage, _, err := DecodeStakeExtraV4(tx.Extra)
			if err == nil {
				if canonical, canonicalErr := crypto.CanonicalKeyImage(keyImage); canonicalErr == nil {
					s.keyImages.remove(canonical)
				}
			}
		}
	}
	onRestored := s.OnUTXORestored
	onDeleted := s.OnUTXODeleted
	s.mu.Unlock()

	// Persistent I/O must not run while holding the UTXO mutex.  Attempt every
	// inverse update so one failed key does not leave the remaining keys stale.
	var firstErr error
	if onRestored != nil {
		for _, key := range restoredKeys {
			if err := onRestored(key.TxHash, key.OutputIndex); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("persist restored UTXO %x:%d: %w",
					key.TxHash[:8], key.OutputIndex, err)
			}
		}
	}
	if onDeleted != nil {
		for _, key := range deletedKeys {
			if err := onDeleted(key.TxHash, key.OutputIndex); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("delete rolled-back UTXO %x:%d: %w",
					key.TxHash[:8], key.OutputIndex, err)
			}
		}
	}
	return firstErr
}

// MarkStaked burns a UTXO for staking: removes it from the active set so it
// cannot be spent in a normal RingCT transaction or re-used as a ring decoy.
// The UTXO data is preserved in stakedUTXOs (not discarded) so that
// UnmarkStaked can restore it for transactional rollback.
// Returns an error if the UTXO is not in the active set or already staked.  (C-1 fix).
func (s *UTXOSet) MarkStaked(txHash crypto.Hash32, outIdx uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := UTXOKey{TxHash: txHash, OutputIndex: outIdx}
	if _, already := s.stakedUTXOs[k]; already {
		return fmt.Errorf("UTXO %x:%d already staked", txHash[:8], outIdx)
	}
	u, ok := s.utxos[k]
	if !ok {
		return fmt.Errorf("UTXO %x:%d not found in active set", txHash[:8], outIdx)
	}
	// Remove from both active indices — cannot be spent or used as ring decoy.
	delete(s.byPubKey, u.OneTimePub)
	delete(s.utxos, k)
	s.stakedUTXOs[k] = u // store data so UnmarkStaked can restore it
	return nil
}

// MarkStakedKnown marks a UTXO as staked during startup replay of historical
// committed blocks without requiring it to be present in the active set (it was
// already removed by MarkStaked in a previous run).  Unlike MarkStaked, it never
// returns an error for an already-absent UTXO.  If the UTXO is in the active set
// (populated by the startup UTXO rebuild scan), it is removed there first exactly
// as MarkStaked would do.  The existing UTXO data is preferred over the provided
// u descriptor (which may have a zero OneTimePub) so that UnmarkStaked can restore
// the correct entry on rollback.
// Idempotent: a second call for the same key is a no-op.
func (s *UTXOSet) MarkStakedKnown(txHash crypto.Hash32, outIdx uint32, u *UTXO) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := UTXOKey{TxHash: txHash, OutputIndex: outIdx}
	if _, already := s.stakedUTXOs[k]; already {
		return // idempotent
	}
	// If the UTXO is currently in the active set (e.g. from the startup rebuild
	// scan), use its data for the staked record and remove it from the active
	// indices — exactly matching MarkStaked behavior.
	if existing, ok := s.utxos[k]; ok {
		delete(s.byPubKey, existing.OneTimePub)
		delete(s.utxos, k)
		s.stakedUTXOs[k] = existing // correct data including OneTimePub
		return
	}
	// UTXO absent from active set (e.g. node upgraded mid-chain without a rebuild
	// or UTXO was already removed): store the provided descriptor so IsStaked()
	// returns true and prevents collateral reuse.
	s.stakedUTXOs[k] = cloneUTXO(u)
}

// UnmarkStaked reverses MarkStaked for transactional rollback: moves the UTXO
// back into the active set and removes it from the staked set.  No-op if the
// UTXO is not in the staked set.
func (s *UTXOSet) UnmarkStaked(txHash crypto.Hash32, outIdx uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := UTXOKey{TxHash: txHash, OutputIndex: outIdx}
	u, ok := s.stakedUTXOs[k]
	if !ok {
		return // already gone (no-op)
	}
	delete(s.stakedUTXOs, k)
	s.utxos[k] = u
	s.byPubKey[u.OneTimePub] = u
}

// ReleaseStakedBatch atomically returns an exact set of staked outputs to the
// spendable UTXO indexes. It rejects missing, duplicated, locked, or
// public-key-colliding outputs before changing any state.
func (s *UTXOSet) ReleaseStakedBatch(keys []UTXOKey) ([]*UTXO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	seenKeys := make(map[UTXOKey]struct{}, len(keys))
	seenPublics := make(map[crypto.Point32]struct{}, len(keys))
	outputs := make([]*UTXO, len(keys))
	for i, key := range keys {
		if key.TxHash == (crypto.Hash32{}) {
			return nil, fmt.Errorf("release staked batch: zero outpoint hash")
		}
		if _, duplicate := seenKeys[key]; duplicate {
			return nil, fmt.Errorf("release staked batch: duplicate outpoint")
		}
		seenKeys[key] = struct{}{}
		u := s.stakedUTXOs[key]
		if u == nil {
			return nil, fmt.Errorf("release staked batch: output %x:%d is not staked",
				key.TxHash[:8], key.OutputIndex)
		}
		if s.utxos[key] != nil {
			return nil, fmt.Errorf("release staked batch: output %x:%d is already active",
				key.TxHash[:8], key.OutputIndex)
		}
		if u.ProtocolLocked {
			return nil, fmt.Errorf("release staked batch: output %x:%d is protocol locked",
				key.TxHash[:8], key.OutputIndex)
		}
		if active := s.byPubKey[u.OneTimePub]; active != nil {
			return nil, fmt.Errorf("release staked batch: output key already active")
		}
		if spent := s.spentPubKeys[u.OneTimePub]; spent != nil {
			return nil, fmt.Errorf("release staked batch: output key collides with a spent decoy")
		}
		if _, duplicate := seenPublics[u.OneTimePub]; duplicate {
			return nil, fmt.Errorf("release staked batch: duplicate active output key")
		}
		seenPublics[u.OneTimePub] = struct{}{}
		outputs[i] = cloneUTXO(u)
	}
	for key, u := range s.stakedUTXOs {
		if _, beingReleased := seenKeys[key]; beingReleased || u == nil {
			continue
		}
		if _, publicBeingReleased := seenPublics[u.OneTimePub]; publicBeingReleased {
			return nil, fmt.Errorf("release staked batch: output key collides with another staked output")
		}
	}
	for _, u := range outputs {
		key := UTXOKey{TxHash: u.TxHash, OutputIndex: u.OutputIndex}
		delete(s.stakedUTXOs, key)
		s.utxos[key] = u
		s.byPubKey[u.OneTimePub] = u
	}
	return outputs, nil
}

// ReplaceStakedCollateralBatch atomically consumes the old retained outputs
// and moves the already-created, owner-recoverable remainder outputs into the
// staked set. The caller burns source key images and records rollback copies
// while holding the validator-registry lock.
func (s *UTXOSet) ReplaceStakedCollateralBatch(
	sources []UTXOKey,
	replacements []UTXOKey,
) ([]*UTXO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	seenSources := make(map[UTXOKey]struct{}, len(sources))
	sourcePublics := make(map[crypto.Point32]struct{}, len(sources))
	consumed := make([]*UTXO, len(sources))
	for i, key := range sources {
		if key.TxHash == (crypto.Hash32{}) {
			return nil, fmt.Errorf("replace collateral batch: zero source outpoint")
		}
		if _, duplicate := seenSources[key]; duplicate {
			return nil, fmt.Errorf("replace collateral batch: duplicate source outpoint")
		}
		seenSources[key] = struct{}{}
		u := s.stakedUTXOs[key]
		if u == nil || s.utxos[key] != nil {
			return nil, fmt.Errorf("replace collateral batch: source %x:%d is not exclusively staked",
				key.TxHash[:8], key.OutputIndex)
		}
		if _, duplicate := sourcePublics[u.OneTimePub]; duplicate {
			return nil, fmt.Errorf("replace collateral batch: duplicate source one-time key")
		}
		sourcePublics[u.OneTimePub] = struct{}{}
		consumed[i] = cloneUTXO(u)
	}

	seenReplacements := make(map[UTXOKey]struct{}, len(replacements))
	replacementPublics := make(map[crypto.Point32]struct{}, len(replacements))
	replacementOutputs := make([]*UTXO, len(replacements))
	for i, key := range replacements {
		if key.TxHash == (crypto.Hash32{}) {
			return nil, fmt.Errorf("replace collateral batch: zero replacement outpoint")
		}
		if _, duplicate := seenReplacements[key]; duplicate {
			return nil, fmt.Errorf("replace collateral batch: duplicate replacement outpoint")
		}
		if _, source := seenSources[key]; source {
			return nil, fmt.Errorf("replace collateral batch: source reused as replacement")
		}
		seenReplacements[key] = struct{}{}
		u := s.utxos[key]
		if u == nil || s.stakedUTXOs[key] != nil || u.ProtocolLocked {
			return nil, fmt.Errorf("replace collateral batch: replacement %x:%d is not an active unlocked output",
				key.TxHash[:8], key.OutputIndex)
		}
		if _, reused := sourcePublics[u.OneTimePub]; reused {
			return nil, fmt.Errorf("replace collateral batch: replacement reuses a consumed one-time key")
		}
		if _, duplicate := replacementPublics[u.OneTimePub]; duplicate {
			return nil, fmt.Errorf("replace collateral batch: duplicate replacement one-time key")
		}
		replacementPublics[u.OneTimePub] = struct{}{}
		if active := s.byPubKey[u.OneTimePub]; active != nil &&
			(active.TxHash != key.TxHash || active.OutputIndex != key.OutputIndex) {
			return nil, fmt.Errorf("replace collateral batch: replacement key collides with active output")
		}
		for stakedKey, staked := range s.stakedUTXOs {
			if _, beingConsumed := seenSources[stakedKey]; beingConsumed || staked == nil {
				continue
			}
			if staked.OneTimePub == u.OneTimePub {
				return nil, fmt.Errorf("replace collateral batch: replacement key collides with retained output")
			}
		}
		replacementOutputs[i] = u
	}

	for _, key := range sources {
		delete(s.stakedUTXOs, key)
	}
	for i, key := range replacements {
		u := replacementOutputs[i]
		delete(s.utxos, key)
		if active := s.byPubKey[u.OneTimePub]; active != nil &&
			active.TxHash == key.TxHash && active.OutputIndex == key.OutputIndex {
			delete(s.byPubKey, u.OneTimePub)
		}
		s.stakedUTXOs[key] = u
	}
	return consumed, nil
}

// ConsumeStakedForSlash atomically removes a staked collateral UTXO during
// canonical slash settlement and returns a deep copy so the caller can restore
// it via RestoreStakedFromSlash if block insertion fails.
func (s *UTXOSet) ConsumeStakedForSlash(txHash crypto.Hash32, outIdx uint32) (*UTXO, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := UTXOKey{TxHash: txHash, OutputIndex: outIdx}
	u, ok := s.stakedUTXOs[k]
	if !ok || u == nil {
		return nil, fmt.Errorf("staked collateral UTXO %x:%d not found", txHash[:8], outIdx)
	}
	delete(s.stakedUTXOs, k)
	return cloneUTXO(u), nil
}

// ConsumeStakedForSlashKnown removes a staked collateral UTXO during startup
// replay without failing if a snapshot already omitted it.
func (s *UTXOSet) ConsumeStakedForSlashKnown(txHash crypto.Hash32, outIdx uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.stakedUTXOs, UTXOKey{TxHash: txHash, OutputIndex: outIdx})
}

// RestoreStakedFromSlash reverses ConsumeStakedForSlash during rollback.
func (s *UTXOSet) RestoreStakedFromSlash(u *UTXO) {
	if u == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := UTXOKey{TxHash: u.TxHash, OutputIndex: u.OutputIndex}
	s.stakedUTXOs[k] = cloneUTXO(u)
}

// IsStaked returns true if the UTXO has been burned for staking.
func (s *UTXOSet) IsStaked(txHash crypto.Hash32, outIdx uint32) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.stakedUTXOs[UTXOKey{TxHash: txHash, OutputIndex: outIdx}]
	return ok
}

// SampleDecoys returns up to count Phase 2 ring decoys from the spentPubKeys
// pool — UTXOs that have already been spent and are therefore absent from
// byPubKey.  Because they are absent, C-0 skips them exactly as it skips Phase
// 1 random keys, so adding them to a ring does NOT trigger a commitment-mismatch
// error for the real (unspent) ring member.
//
// Security invariant: the real spending key belongs to an UNSPENT UTXO that IS
// in byPubKey; C-0 checks its commitment against inp.AmountCommit and rejects
// forgery.  Spent decoys are transparent to C-0 because they are absent.
//
// Any UTXO whose OneTimePub appears in exclude is omitted; callers use this to
// prevent the real input from appearing as its own decoy.
//
// Selection uses cryptographic entropy to protect the anonymity set.
// If fewer than count candidates
// remain after exclusions, all available candidates are returned — txBuildRing
// fills the remaining ring slots with Phase 1 random keys.
func (s *UTXOSet) SampleDecoys(count int, exclude map[crypto.Point32]bool) []DecoyUTXO {
	out, _ := s.sampleDecoys(count, exclude, cryptorand.Reader)
	return out
}

// The reader is scoped to one call so tests never replace process-wide entropy.
func (s *UTXOSet) sampleDecoys(count int, exclude map[crypto.Point32]bool, entropy io.Reader) ([]DecoyUTXO, error) {
	if count <= 0 {
		return nil, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	candidates := make([]*UTXO, 0, len(s.spentPubKeys)+len(s.byPubKey))
	for pub, u := range s.spentPubKeys {
		if !exclude[pub] && !isProtocolLockedUTXO(u) {
			candidates = append(candidates, u)
		}
	}

	return sampleDecoyCandidates(candidates, count, entropy)
}

// SampleCLSAGDecoys returns real on-chain decoys for v5. Unlike historical
// SampleDecoys, it may draw both active outputs and retained spent members:
// CLSAG validates the commitment paired with every ring key and does not reveal
// which member is being spent.
func (s *UTXOSet) SampleCLSAGDecoys(count int, exclude map[crypto.Point32]bool) []DecoyUTXO {
	out, err := s.sampleCLSAGDecoys(count, exclude, cryptorand.Reader)
	if err != nil {
		return nil
	}
	return out
}

func isStakedUTXOKey(staked map[UTXOKey]*UTXO, u *UTXO) bool {
	if u == nil {
		return false
	}
	_, ok := staked[UTXOKey{TxHash: u.TxHash, OutputIndex: u.OutputIndex}]
	return ok
}

func (s *UTXOSet) sampleCLSAGDecoys(count int, exclude map[crypto.Point32]bool, entropy io.Reader) ([]DecoyUTXO, error) {
	if count <= 0 {
		return nil, nil
	}
	s.mu.RLock()
	store := s.ringMembers
	filtered := make(map[crypto.Point32]bool, len(exclude)+len(s.stakedUTXOs))
	stakedOutpoints := make(map[UTXOKey]bool, len(s.stakedUTXOs))
	for pub, excluded := range exclude {
		if excluded {
			filtered[pub] = true
		}
	}
	for key, u := range s.stakedUTXOs {
		stakedOutpoints[key] = true
		if u != nil && u.OneTimePub != (crypto.Point32{}) {
			filtered[u.OneTimePub] = true
		}
	}
	s.mu.RUnlock()
	if store != nil {
		// The persistent index owns its entropy; do not fall back to RAM on error.
		// Exclude staked outputs during sampling, not after it: CLSAG requires a
		// complete ring of authentic on-chain members, so post-filtering can
		// leave the transaction builder with too few decoys.
		var sampled []DecoyUTXO
		var err error
		if filteredStore, ok := store.(RingMemberFilterStore); ok {
			sampled, err = filteredStore.SampleRingMembersExcluding(count, exclude, stakedOutpoints)
		} else {
			for _, u := range s.stakedUTXOs {
				if u == nil || u.OneTimePub == (crypto.Point32{}) {
					return nil, fmt.Errorf("ring sampling: staked output identity unavailable")
				}
			}
			sampled, err = store.SampleRingMembers(count, filtered)
		}
		if err != nil {
			return nil, err
		}
		// Defend against backends that do not honor public-key exclusions.
		out := sampled[:0]
		for _, candidate := range sampled {
			if !filtered[candidate.OneTimePub] {
				out = append(out, candidate)
			}
		}
		return out, nil
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	candidates := make([]*UTXO, 0, len(s.spentPubKeys)+len(s.byPubKey))
	for pub, u := range s.spentPubKeys {
		// Match in-memory ring lookup precedence if historical pools overlap.
		// Never return two entries for one public key or its stale commitment.
		if _, active := s.byPubKey[pub]; active {
			continue
		}
		if !filtered[pub] && !isStakedUTXOKey(s.stakedUTXOs, u) && !isProtocolLockedUTXO(u) {
			candidates = append(candidates, u)
		}
	}
	for pub, u := range s.byPubKey {
		if !filtered[pub] && !isStakedUTXOKey(s.stakedUTXOs, u) && !isProtocolLockedUTXO(u) {
			candidates = append(candidates, u)
		}
	}

	return sampleDecoyCandidates(candidates, count, entropy)
}

// ApplyBlockForSpentDecoys rebuilds the spentPubKeys pool during a node restart.
// It must be called after the active UTXO set has been fully restored from the
// persistent store (IterUTXOs → Add).  For each spending input in the block it
// finds the ring member in byPubKey whose AmountCommit equals inp.AmountCommit
// and moves it to spentPubKeys — exactly the transition that ApplyBlock performs
// at runtime when a new block is committed.
//
// The method is idempotent: if a member was already moved (spent by an earlier
// block in the replay sequence) it will be absent from byPubKey and is silently
// skipped.  Call this for every canonical block from genesis to chain tip in
// ascending height order.
func (s *UTXOSet) ApplyBlockForSpentDecoys(block *Block) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, tx := range block.Txs {
		if tx.UsesCLSAG() {
			// The hidden real position cannot be safely removed on replay.
			continue
		}
		for _, inp := range tx.Inputs {
			for _, member := range stateTransitionRingMembers(tx, inp) {
				if utxo, ok := s.byPubKey[member]; ok {
					if utxo.AmountCommit == inp.AmountCommit {
						delete(s.byPubKey, member)
						// Mirror the primary-index delete from ApplyBlock so that the
						// startup spent-decoy rebuild does not leave s.utxos inflated
						// with spent outputs when called during a full block scan.
						delete(s.utxos, UTXOKey{TxHash: utxo.TxHash, OutputIndex: utxo.OutputIndex})
						if len(s.spentPubKeys) < maxSpentDecoys {
							s.spentPubKeys[member] = utxo
						}
						break
					}
				}
			}
		}
	}
}

func stateTransitionRingMembers(tx Transaction, inp RingInput) []crypto.RingMember {
	if tx.IsLPoDPosition() {
		if len(inp.Ring) == 0 {
			return nil
		}
		return inp.Ring[:1] // native proof authenticates exactly source index zero
	}
	if tx.Version != TxVersionCommitmentBinding {
		return inp.Ring
	}
	idx := int(inp.RealIndex)
	if idx < 0 || idx >= len(inp.Ring) {
		return nil
	}
	return inp.Ring[idx : idx+1]
}

// SpentDecoyCount returns the number of spent UTXOs in the decoy pool.
// Used for logging and diagnostics; not a security-critical value.
func (s *UTXOSet) SpentDecoyCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.spentPubKeys)
}

// AddSpentDecoyForTest directly inserts a UTXO into the spentPubKeys pool.
// For use in unit tests only; production code populates spentPubKeys through
// ApplyBlock when a block containing a spending transaction is committed.
func (s *UTXOSet) AddSpentDecoyForTest(u *UTXO) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.spentPubKeys[u.OneTimePub] = u
}

// Count returns the number of UTXOs in the set (for diagnostics).
func (s *UTXOSet) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.utxos)
}

// KeyImagesCount returns the number of key images in the 'recent' map.
// Historical key images live in kiDB (LevelDB) and are not counted here;
// call db.IterKeyImages with a counter for the full persistent total.
// With the LevelDB-backed design this value is near-zero at startup and grows
// only until the next CompactKeyImages flush (every ≈100 blocks).
func (s *UTXOSet) KeyImagesCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keyImages.length()
}

// KeyImagesRecentCount returns the number of key images in the 'recent' map.
// With the LevelDB-backed design this is identical to KeyImagesCount;
// the old sorted/recent distinction no longer applies.
func (s *UTXOSet) KeyImagesRecentCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.keyImages.recent)
}

// CompactKeyImages reduces per-entry memory overhead for the 'recent' map:
//
//   - Production (kiDB set): flushes 'recent' to the persistent LevelDB store
//     and clears the map.  After the flush, IsSpent lookups go directly to
//     LevelDB (OS page cache, sub-millisecond), keeping RSS proportional to
//     blocks seen since the last flush, not to total chain history.
//
//   - Tests (kiDB nil): merges 'recent' into the compact 'sorted' slice
//     (32 B/entry vs ≈150 B map bucket), mirroring the old two-tier behavior
//     so test assertions on KeyImagesRecentCount() and KeyImagesCount() pass.
//
// Call periodically (every GC cycle) with runtime.GC()+debug.FreeOSMemory()
// so the OS page allocator reclaims map-bucket memory.
func (s *UTXOSet) CompactKeyImages() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := len(s.keyImages.recent)
	if before == 0 {
		return 0 // nothing to compact
	}
	if s.keyImages.kiDB != nil {
		// Production path: flush all recent entries to the persistent key-image
		// store and clear the map.  MarkKeyImageSpent is idempotent; duplicate
		// writes from OnBlockAccepted are safe.  Errors are best-effort — the
		// block is already accepted and the k/ index is a startup optimisation.
		for ki := range s.keyImages.recent {
			_ = s.keyImages.kiDB.MarkKeyImageSpent(ki)
		}
		s.keyImages.recent = nil
	} else {
		// Test path (kiDB nil): merge recent into the sorted slice so binary-
		// search lookups and KeyImagesRecentCount()==0 assertions pass.
		merged := make([]crypto.KeyImage, len(s.keyImages.sorted), len(s.keyImages.sorted)+before)
		copy(merged, s.keyImages.sorted)
		for ki := range s.keyImages.recent {
			merged = append(merged, ki)
		}
		sort.Slice(merged, func(i, j int) bool { return kiLess(merged[i], merged[j]) })
		s.keyImages.sorted = merged
		s.keyImages.recent = nil
	}
	return before
}

// All returns the current UTXO references (for read-only testing / export).
// Callers must not mutate the returned records; use PatchAmountCommit or the
// block mutation methods so snapshot views remain immutable.
func (s *UTXOSet) All() []*UTXO {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*UTXO, 0, len(s.utxos))
	for _, u := range s.utxos {
		out = append(out, u)
	}
	return out
}

// IterKeyImages calls fn for every spent key image currently held in memory.
//
// In production (kiDB set): only 'recent' is visited — it is small (≤ ~100
// blocks of KIs, flushed by CompactKeyImages).  Historical KIs live in kiDB
// (LevelDB); use db.IterKeyImages for a complete walk of the persistent index.
//
// In tests (kiDB nil): both 'sorted' and 'recent' are visited so that the
// phantom-KI check sees every entry regardless of compaction state.
//
// Holds the read lock for the full duration; fn must not acquire any UTXOSet
// locks.
func (s *UTXOSet) IterKeyImages(fn func(crypto.KeyImage)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	// Always visit sorted (empty in production; holds compacted entries in tests).
	for _, ki := range s.keyImages.sorted {
		fn(ki)
	}
	for ki := range s.keyImages.recent {
		fn(ki)
	}
}

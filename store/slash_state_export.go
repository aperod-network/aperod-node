package store

// Deterministic per-domain serialization of the consensus state at one tip.
//
// Every key of the node database is assigned to exactly one of the checkpoint
// domains or to the explicit list of node-local data. An unrecognised key
// aborts the export, so a new state namespace cannot be silently left out of
// the certified root.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

const (
	slashStateSectionMagic = "APSS1\x00"
	slashStateMaxKey       = 1 << 12
	slashStateMaxValue     = 64 << 20
	// Virtual records carry state held in memory. The 0xff lead byte keeps
	// them after every database key, preserving strict key order.
	slashStateVirtual = "\xff"
)

// SlashStateMemory is the consensus state that does not live in the database.
// It must be captured at the same tip as the database snapshot.
type SlashStateMemory struct {
	Registry core.RegistrySnapshot
	UTXOs    core.UTXOSnapshot
	// Rules is the canonical encoding of the active consensus configuration.
	Rules       []byte
	NextBaseFee uint64
}

// SlashStateCapture is an immutable view of the state at one canonical tip.
type SlashStateCapture struct {
	snapshot *leveldb.Snapshot
	memory   SlashStateMemory
	Height   uint64
	Hash     crypto.Hash32
	// Guard, when set, is polled during the export; an error aborts it.
	Guard func() error
}

// CheckSlashStateExportSpace fails when the filesystem at path no longer has
// the reserved headroom, so an export cannot fill a node's disk.
func CheckSlashStateExportSpace(path string) error {
	return checkBackupDiskSpace(path, 0, availableDiskBytes)
}

// SlashStateExport describes the section files written for one capture.
type SlashStateExport struct {
	Height   uint64
	Hash     crypto.Hash32
	Genesis  crypto.Hash32
	Sections []core.SlashStateSection
	Sizes    []uint64
}

// CaptureSlashState pins the database. The caller must prevent canonical
// commits while taking both this capture and the in-memory snapshots.
func (d *DB) CaptureSlashState(memory SlashStateMemory) (*SlashStateCapture, error) {
	snapshot, err := d.db.GetSnapshot()
	if err != nil {
		return nil, fmt.Errorf("slash state export: database snapshot: %w", err)
	}
	hash, height, err := validateSnapshotTip(snapshot)
	if err != nil {
		snapshot.Release()
		return nil, fmt.Errorf("slash state export: %w", err)
	}
	return &SlashStateCapture{snapshot: snapshot, memory: memory, Height: height, Hash: hash}, nil
}

// Release frees the database snapshot.
func (c *SlashStateCapture) Release() {
	if c != nil && c.snapshot != nil {
		c.snapshot.Release()
		c.snapshot = nil
	}
}

// classifySlashStateKey returns the domain that commits to key, or "" for data
// that is node-local, private or derived and therefore differs between honest
// validators.
func classifySlashStateKey(key []byte) (string, error) {
	k := string(key)
	has := func(prefixes ...string) bool {
		for _, p := range prefixes {
			if strings.HasPrefix(k, p) {
				return true
			}
		}
		return false
	}
	switch {
	case has("b/", "h/", "m/tip/"):
		return "tip-state", nil // block bodies are filtered by the exporter
	case has("u/", "su/", "k/", "rm/"):
		return "utxo-state", nil
	case has("sb/"):
		return "staking-state", nil
	case has("a/", "m/avm/commit/"):
		return "avm-state", nil
	case has("sale/state/", "sale/o/", "sale/p/"):
		return "sale-state", nil
	case has("lpod/checkpoint/v1/", "lpod/activation", "m/lpod/activation"):
		return "lpod-state", nil
	case has("m/staking_pool_remaining"):
		return "economic-state", nil
	case has("m/guardian_fund_binding_v1"):
		return "chain-rules", nil
	case has(string(finalityCommitteePrefix)):
		return "finality-state", nil
	case has(
		// Local signing fences, vote journals and pending evidence.
		"consensus/local_", string(finalityVotePrefix), string(voteEquivocationPrefix),
		"consensus/finality_certificate/", "consensus/pending-slash-block/",
		"consensus/slash-branch-body/", "consensus/slash-state-checkpoint/",
		"consensus/slash-replay-archive-activation/", "finality/pending-slash-vote/",
		"meta/slash-header-evidence/",
		// Rebuildable or private API and merchant indexes.
		"lpod/wallet", "lpod/earnings", "lpod/block-audit", "lpod/daily-job",
		"sale/order", "sale/pending/", "sale/invoice/", "sale/recovery/",
		"sale/journal/", "sale/retention-index/", "sale/retained-block/",
		"t/", "rs1/", "ri1/",
		// Local counters, caches and maintenance cursors.
		"m/admin_mint/", "m/tx_total", "m/txidx_complete_height", "m/last_snap_",
		"m/active_utxo_count/", "m/ring-member-index-v1", "m/ring-sampling-v1/",
		"m/prune_cursor", "m/startup/", "m/lpod/daily-job", "m/consensus/", "m/meta/",
	):
		return "", nil
	}
	return "", fmt.Errorf("slash state export: unclassified database key %s", hex.EncodeToString(key))
}

type slashSectionWriter struct {
	file *os.File
	buf  *bufio.Writer
	last []byte
	size uint64
}

func (w *slashSectionWriter) raw(p []byte) error {
	n, err := w.buf.Write(p)
	w.size += uint64(n) // #nosec G115 -- write counts are non-negative
	return err
}

func (w *slashSectionWriter) record(key, value []byte) error {
	if len(key) == 0 || len(key) > slashStateMaxKey || len(value) > slashStateMaxValue ||
		bytes.Compare(w.last, key) >= 0 {
		return fmt.Errorf("slash state export: oversized or non-canonical record %x", key)
	}
	w.last = append(w.last[:0], key...)
	var n [4]byte
	for _, part := range [][]byte{key, value} {
		binary.BigEndian.PutUint32(n[:], uint32(len(part))) // #nosec G115 -- bounded above
		if err := w.raw(n[:]); err != nil {
			return err
		}
		if err := w.raw(part); err != nil {
			return err
		}
	}
	return nil
}

// Export writes one file per checkpoint domain into the new private directory
// dir. extraHeights names canonical bodies the consensus rules re-read, in
// addition to genesis, the tip and the LPoD funding block.
func (c *SlashStateCapture) Export(dir string, extraHeights ...uint64) (_ *SlashStateExport, err error) {
	if c == nil || c.snapshot == nil {
		return nil, fmt.Errorf("slash state export: released or missing capture")
	}
	if len(c.memory.Rules) == 0 {
		return nil, fmt.Errorf("slash state export: consensus rules are required")
	}
	get := func(key []byte) ([]byte, error) {
		value, getErr := c.snapshot.Get(key, nil)
		if errors.Is(getErr, leveldb.ErrNotFound) {
			return nil, nil
		}
		return value, getErr
	}
	// canonical returns the height-index hash and the identity of the header,
	// which differ for blocks indexed under a historical header encoding.
	canonical := func(height uint64) (crypto.Hash32, crypto.Hash32, error) {
		var hash, identity crypto.Hash32
		index, err := get(heightKey(height))
		if err != nil || len(index) != len(hash) {
			return hash, identity, fmt.Errorf("slash state export: canonical hash missing at %d: %v", height, err)
		}
		copy(hash[:], index)
		raw, err := get(append(append([]byte(nil), prefixBlock...), hash[:]...))
		var block core.Block
		if err != nil || raw == nil || json.Unmarshal(raw, &block) != nil ||
			block.Header.Height != height ||
			!block.Header.MatchesCanonicalIndexHash(hash, block.Header.ValidatorPub) {
			return hash, identity, fmt.Errorf("slash state export: canonical body unavailable at %d: %v", height, err)
		}
		return hash, block.Hash(), nil
	}

	genesisIndex, genesis, err := canonical(0)
	if err != nil {
		return nil, err
	}
	blocks := map[crypto.Hash32]bool{genesisIndex: true, c.Hash: true}
	for _, height := range append([]uint64{c.Height}, extraHeights...) {
		if height > c.Height {
			continue
		}
		hash, _, err := canonical(height)
		if err != nil {
			return nil, err
		}
		blocks[hash] = true
	}
	// Only the tip and funding LPoD checkpoints are consensus inputs forward
	// of the tip; older per-block checkpoints are history.
	lpodKeys := map[string]bool{}
	var vesting []byte
	if raw, err := get(lpodKey(c.Hash)); err != nil {
		return nil, fmt.Errorf("slash state export: tip LPoD checkpoint: %w", err)
	} else if raw != nil {
		var checkpoint LPoDCheckpoint
		if err := json.Unmarshal(raw, &checkpoint); err != nil {
			return nil, fmt.Errorf("slash state export: tip LPoD checkpoint: %w", err)
		}
		lpodKeys[string(lpodKey(c.Hash))] = true
		if checkpoint.GenesisVesting != nil {
			if vesting, err = json.Marshal(checkpoint.GenesisVesting); err != nil {
				return nil, err
			}
		}
		if a := checkpoint.Allocation; a != nil {
			hash, _, err := canonical(a.FundingHeight)
			if err != nil || hash != a.FundingBlock {
				return nil, fmt.Errorf("slash state export: LPoD funding block is not canonical: %v", err)
			}
			funding, err := get(lpodKey(hash))
			if err != nil || funding == nil {
				return nil, fmt.Errorf("slash state export: LPoD funding checkpoint missing: %v", err)
			}
			lpodKeys[string(lpodKey(hash))] = true
			blocks[hash] = true
		}
	}

	if err := os.Mkdir(dir, slashStateCheckpointArchiveDirMode); err != nil {
		return nil, fmt.Errorf("slash state export: create directory (must be absent): %w", err)
	}
	names := core.SlashStateCheckpointSections()
	writers := make(map[string]*slashSectionWriter, len(names))
	defer func() {
		for _, w := range writers {
			_ = w.file.Close()
		}
		if err != nil {
			err = errors.Join(err, os.RemoveAll(dir))
		}
	}()
	for _, name := range names {
		file, err := os.OpenFile(filepath.Join(dir, name+".bin"), // #nosec G304 -- fixed schema names
			os.O_WRONLY|os.O_CREATE|os.O_EXCL, slashStateCheckpointArchiveFileMode)
		if err != nil {
			return nil, fmt.Errorf("slash state export: create section: %w", err)
		}
		w := &slashSectionWriter{file: file, buf: bufio.NewWriterSize(file, 256<<10)}
		writers[name] = w
		if err := w.raw([]byte(slashStateSectionMagic + name + "\x00")); err != nil {
			return nil, err
		}
	}

	epoch := c.Height / core.EpochLength
	minCommittee := finalityCommitteeKey(epoch - min(epoch, 1))
	maxCommittee := finalityCommitteeKey(epoch)
	tipMarker := binary.LittleEndian.AppendUint64([]byte("m/avm/commit/"), c.Height)

	iter := c.snapshot.NewIterator(nil, nil)
	defer iter.Release()
	for scanned := 0; iter.Next(); scanned++ {
		if c.Guard != nil && scanned%10_000 == 0 {
			if err := c.Guard(); err != nil {
				return nil, err
			}
		}
		key, value := iter.Key(), iter.Value()
		domain, err := classifySlashStateKey(key)
		if err != nil {
			return nil, err
		}
		switch {
		case domain == "":
			continue
		case bytes.HasPrefix(key, prefixBlock):
			var hash crypto.Hash32
			if len(key) != len(prefixBlock)+len(hash) {
				return nil, fmt.Errorf("slash state export: malformed block key %x", key)
			}
			copy(hash[:], key[len(prefixBlock):])
			if !blocks[hash] {
				continue
			}
		case bytes.HasPrefix(key, []byte("lpod/checkpoint/")):
			if !lpodKeys[string(key)] {
				continue
			}
		case domain == "finality-state":
			if bytes.Compare(key, minCommittee) < 0 || bytes.Compare(key, maxCommittee) > 0 {
				continue
			}
		case bytes.HasPrefix(key, []byte("m/avm/commit/")):
			if !bytes.Equal(key, tipMarker) {
				continue
			}
		case bytes.HasPrefix(key, prefixUTXO), bytes.HasPrefix(key, prefixRingMember):
			// Re-encode so the writing binary's JSON layout cannot leak
			// into the root.
			var u StoredUTXO
			if err := json.Unmarshal(value, &u); err != nil {
				return nil, fmt.Errorf("slash state export: corrupt output record %x: %w", key, err)
			}
			if value, err = json.Marshal(u); err != nil {
				return nil, err
			}
		}
		if err := writers[domain].record(key, value); err != nil {
			return nil, err
		}
	}
	if err := iter.Error(); err != nil {
		return nil, fmt.Errorf("slash state export: scan database: %w", err)
	}
	if err := c.writeMemory(writers, vesting); err != nil {
		return nil, err
	}

	export := &SlashStateExport{Height: c.Height, Hash: c.Hash, Genesis: genesis}
	for _, name := range names {
		w := writers[name]
		if err := w.buf.Flush(); err != nil {
			return nil, err
		}
		if err := w.file.Sync(); err != nil {
			return nil, err
		}
		digest, err := digestSlashSectionFile(dir, name, w.size, c.Guard)
		if err != nil {
			return nil, err
		}
		export.Sections = append(export.Sections, core.SlashStateSection{Name: name, Digest: digest})
		export.Sizes = append(export.Sizes, w.size)
	}
	return export, nil
}

func digestSlashSectionFile(dir, name string, size uint64, guard func() error) (crypto.Hash32, error) {
	file, err := os.Open(filepath.Join(dir, name+".bin")) // #nosec G304 -- fixed schema names
	if err != nil {
		return crypto.Hash32{}, err
	}
	digest, err := core.SlashStateSectionDigestFromReader(name, size, GuardSlashReplayReader(file, guard))
	return digest, errors.Join(err, file.Close())
}

func (c *SlashStateCapture) writeMemory(writers map[string]*slashSectionWriter, vesting []byte) error {
	put := func(domain, key string, value any) error {
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		return writers[domain].record([]byte(slashStateVirtual+key), raw)
	}
	if err := writers["chain-rules"].record([]byte(slashStateVirtual+"rules"), c.memory.Rules); err != nil {
		return err
	}
	if err := put("economic-state", "next_base_fee", c.memory.NextBaseFee); err != nil {
		return err
	}
	if vesting != nil {
		if err := writers["vesting-state"].record([]byte(slashStateVirtual+"vesting"), vesting); err != nil {
			return err
		}
	}

	registry := c.memory.Registry
	ids := make([]string, 0, len(registry.Validators))
	for id := range registry.Validators {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		e := registry.Validators[id]
		if e == nil {
			return fmt.Errorf("slash state export: nil validator entry %s", id)
		}
		if err := put("validator-registry", "validator/"+id, e); err != nil {
			return err
		}
		// Projections of the same entry; import re-derives them, so a section
		// that disagrees with the registry changes the recomputed root.
		if err := put("inactivity-state", "inactivity/"+id, []uint64{
			e.InactivityScore, e.InactivityScoreEpoch,
			e.InactivityPenaltyDueEpoch, e.LastInactivityPenaltyEpoch,
		}); err != nil {
			return err
		}
		if err := put("participation-state", "participation/"+id, struct {
			Epoch, FinalizedHeight       uint64
			HasRecord, HasFinalizedBlock bool
		}{e.LastParticipationEpoch, e.LastFinalizedHeight, e.HasParticipationRecord, e.HasFinalizedHeight}); err != nil {
			return err
		}
	}
	if err := put("staking-state", "registry/dynamic_min", registry.DynamicMinNAPR); err != nil {
		return err
	}
	events := make([]string, 0, len(registry.SlashedEvents))
	for id := range registry.SlashedEvents {
		events = append(events, id)
	}
	sort.Strings(events)
	for _, id := range events {
		if err := put("slash-state", "slash/"+id, registry.SlashedEvents[id]); err != nil {
			return err
		}
	}

	// The rollback journal and spent-decoy pool depend on each node's local
	// history and capacity, and key images are read from the database.
	for _, set := range []struct {
		name  string
		utxos []*core.UTXO
	}{{"active", c.memory.UTXOs.ActiveUTXOs}, {"staked", c.memory.UTXOs.StakedUTXOs}} {
		sorted := SortedSlashStateUTXOs(set.utxos)
		for i, u := range sorted {
			if c.Guard != nil && i%10_000 == 0 {
				if err := c.Guard(); err != nil {
					return err
				}
			}
			id := binary.BigEndian.AppendUint32(append([]byte(nil), u.TxHash[:]...), u.OutputIndex)
			if err := put("utxo-state", "utxo/"+set.name+"/"+hex.EncodeToString(id), u); err != nil {
				return err
			}
		}
	}
	return nil
}

// SortedSlashStateUTXOs returns a copy in checkpoint order. Restoring in this
// order also fixes which output wins when two share a one-time key.
func SortedSlashStateUTXOs(utxos []*core.UTXO) []*core.UTXO {
	sorted := append([]*core.UTXO(nil), utxos...)
	sort.Slice(sorted, func(i, j int) bool {
		if cmp := bytes.Compare(sorted[i].TxHash[:], sorted[j].TxHash[:]); cmp != 0 {
			return cmp < 0
		}
		return sorted[i].OutputIndex < sorted[j].OutputIndex
	})
	return sorted
}

// ImportSlashState loads verified section payloads into a NEW database at
// dbPath and returns the in-memory state. open must return each section from
// its first byte. The caller owns the returned database.
func ImportSlashState(dbPath string, open func(name string) (io.Reader, error)) (_ *DB, _ SlashStateMemory, err error) {
	var memory SlashStateMemory
	if _, statErr := os.Lstat(dbPath); !errors.Is(statErr, os.ErrNotExist) {
		return nil, memory, fmt.Errorf("slash state import: destination must not exist")
	}
	db, err := Open(dbPath)
	if err != nil {
		return nil, memory, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, db.Close(), os.RemoveAll(dbPath))
		}
	}()
	memory.Registry.Validators = map[string]*core.ValidatorEntry{}
	batch := new(leveldb.Batch)
	for _, name := range core.SlashStateCheckpointSections() {
		reader, err := open(name)
		if err != nil {
			return nil, memory, err
		}
		err = readSlashStateSection(name, reader, func(key, value []byte) error {
			if virtual, ok := strings.CutPrefix(string(key), slashStateVirtual); ok {
				return memory.apply(name, virtual, value)
			}
			domain, err := classifySlashStateKey(key)
			if err != nil || domain != name {
				return fmt.Errorf("slash state import: key %x does not belong to %s: %v", key, name, err)
			}
			batch.Put(key, value)
			if batch.Len() < 4096 {
				return nil
			}
			err = db.db.Write(batch, nil)
			batch.Reset()
			return err
		})
		if err != nil {
			return nil, memory, err
		}
	}
	if err := db.db.Write(batch, nil); err != nil {
		return nil, memory, err
	}
	return db, memory, nil
}

func (m *SlashStateMemory) apply(section, key string, value []byte) error {
	kind, id, _ := strings.Cut(key, "/")
	switch {
	case section == "chain-rules" && key == "rules":
		m.Rules = append([]byte(nil), value...)
		return nil
	case section == "economic-state" && key == "next_base_fee":
		return json.Unmarshal(value, &m.NextBaseFee)
	case section == "staking-state" && key == "registry/dynamic_min":
		return json.Unmarshal(value, &m.Registry.DynamicMinNAPR)
	case section == "validator-registry" && kind == "validator":
		var entry core.ValidatorEntry
		if err := json.Unmarshal(value, &entry); err != nil || entry.PubKey.Hex() != id {
			return fmt.Errorf("slash state import: invalid validator entry %s: %v", id, err)
		}
		m.Registry.Validators[id] = &entry
		return nil
	case section == "slash-state" && kind == "slash":
		var record core.SlashedEventRecord
		if err := json.Unmarshal(value, &record); err != nil {
			return fmt.Errorf("slash state import: invalid slash record %s: %w", id, err)
		}
		if m.Registry.SlashedEvents == nil {
			m.Registry.SlashedEvents = map[string]*core.SlashedEventRecord{}
		}
		m.Registry.SlashedEvents[id] = &record
		return nil
	case section == "utxo-state" && kind == "utxo":
		var u core.UTXO
		if err := json.Unmarshal(value, &u); err != nil {
			return fmt.Errorf("slash state import: invalid output: %w", err)
		}
		if strings.HasPrefix(id, "active/") {
			m.UTXOs.ActiveUTXOs = append(m.UTXOs.ActiveUTXOs, &u)
		} else if strings.HasPrefix(id, "staked/") {
			m.UTXOs.StakedUTXOs = append(m.UTXOs.StakedUTXOs, &u)
		} else {
			return fmt.Errorf("slash state import: unknown output set")
		}
		return nil
	case section == "inactivity-state" && kind == "inactivity",
		section == "participation-state" && kind == "participation",
		section == "vesting-state" && key == "vesting":
		return nil // derived; checked by recomputing the root
	}
	return fmt.Errorf("slash state import: unexpected record %q in %s", key, section)
}

func readSlashStateSection(name string, source io.Reader, apply func(key, value []byte) error) error {
	r := bufio.NewReaderSize(source, 256<<10)
	header := make([]byte, len(slashStateSectionMagic)+len(name)+1)
	if _, err := io.ReadFull(r, header); err != nil || string(header) != slashStateSectionMagic+name+"\x00" {
		return fmt.Errorf("slash state import: unknown version or domain for %s", name)
	}
	var last []byte
	read := func(limit uint32) ([]byte, error) {
		var n [4]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return nil, err
		}
		size := binary.BigEndian.Uint32(n[:])
		if size > limit || size > math.MaxInt32 {
			return nil, fmt.Errorf("oversized record")
		}
		part := make([]byte, size)
		_, err := io.ReadFull(r, part)
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return part, err
	}
	for {
		if _, err := r.Peek(1); errors.Is(err, io.EOF) {
			return nil
		}
		key, err := read(slashStateMaxKey)
		if err != nil || len(key) == 0 || bytes.Compare(last, key) >= 0 {
			return fmt.Errorf("slash state import: truncated or unordered %s: %v", name, err)
		}
		value, err := read(slashStateMaxValue)
		if err != nil {
			return fmt.Errorf("slash state import: truncated %s: %v", name, err)
		}
		last = key
		if err := apply(key, value); err != nil {
			return err
		}
	}
}

// StoreBlockIndexes writes the per-transaction and per-output secondary
// indexes that follow a canonical commit.
func (d *DB) StoreBlockIndexes(b *core.Block) error {
	for i, tx := range b.Txs {
		txHash := tx.Hash()
		// Persist tx location so FastForwardWithIndex can restore the
		// in-memory tx index at startup without recomputing tx.Hash().
		if err := d.PutTxIdx(txHash, b.Header.Height, i); err != nil {
			return fmt.Errorf("put tx index (height %d, tx %x): %w",
				b.Header.Height, txHash[:4], err)
		}
		for i, out := range tx.Outputs {
			su := &StoredUTXO{
				TxHash:         txHash,
				OutputIndex:    uint32(i), // #nosec G115 -- block size bounds outputs
				OneTimePub:     out.OneTimePub,
				TxPubKey:       out.TxPubKey,
				AmountCommit:   out.AmountCommit,
				EncAmount:      out.EncAmount,
				BlockHeight:    b.Header.Height,
				ProtocolLocked: tx.IsGuardianFund(),
			}
			if err := d.PutUTXO(txHash, uint32(i), su); err != nil { // #nosec G115
				return fmt.Errorf("put utxo (height %d, tx %x, idx %d): %w",
					b.Header.Height, txHash[:4], i, err)
			}
		}
	}
	return nil
}

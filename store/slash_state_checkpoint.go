package store

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

const slashStateCheckpointMetaPrefix = "consensus/slash-state-checkpoint/v1/"

// SaveSlashStateCheckpoint verifies a quorum-attested checkpoint against the
// canonical genesis, activation parent, and historical committee, then stores
// one immutable certificate. The supplied committee must already be
// independently authenticated by the caller; a committee read from an
// untrusted copied snapshot is not enough.
func (d *DB) SaveSlashStateCheckpoint(
	checkpoint core.SlashStateCheckpoint,
	genesis crypto.Hash32,
	activationHeight uint64,
	committee []crypto.ValidatorPubKey,
	thresholdPPM uint32,
) error {
	if d == nil || d.db == nil {
		return fmt.Errorf("slash state checkpoint: database unavailable")
	}
	d.canonicalMu.Lock()
	defer d.canonicalMu.Unlock()

	snapshot, err := d.db.GetSnapshot()
	if err != nil {
		return fmt.Errorf("slash state checkpoint: open canonical snapshot: %w", err)
	}
	defer snapshot.Release()
	if err := verifySlashStateCheckpointCanonical(
		snapshot, checkpoint, genesis, activationHeight, committee, thresholdPPM,
	); err != nil {
		return err
	}
	encoded, err := checkpoint.MarshalBinary()
	if err != nil {
		return err
	}
	key := slashStateCheckpointMetaKey(genesis, activationHeight)
	prior, err := d.get(key)
	if err != nil {
		return fmt.Errorf("slash state checkpoint: read existing certificate: %w", err)
	}
	if prior != nil {
		if !bytes.Equal(prior, encoded) {
			return fmt.Errorf("slash state checkpoint: conflicting certificate for immutable activation")
		}
		return nil
	}
	if err := d.putSync(key, encoded); err != nil {
		return fmt.Errorf("slash state checkpoint: persist certificate: %w", err)
	}
	return nil
}

// LoadSlashStateCheckpoint reloads and revalidates the immutable checkpoint
// against current canonical indexes. Reorganizations, corruption, wrong
// committee inputs, or altered durable bytes fail closed.
func (d *DB) LoadSlashStateCheckpoint(
	genesis crypto.Hash32,
	activationHeight uint64,
	committee []crypto.ValidatorPubKey,
	thresholdPPM uint32,
) (*core.SlashStateCheckpoint, error) {
	if d == nil || d.db == nil || genesis == (crypto.Hash32{}) || activationHeight < 2 {
		return nil, fmt.Errorf("slash state checkpoint: valid database, genesis, and activation required")
	}
	snapshot, err := d.db.GetSnapshot()
	if err != nil {
		return nil, fmt.Errorf("slash state checkpoint: open canonical snapshot: %w", err)
	}
	defer snapshot.Release()

	raw, err := snapshot.Get(slashStateCheckpointMetaKey(genesis, activationHeight), nil)
	if err == leveldb.ErrNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("slash state checkpoint: read durable certificate: %w", err)
	}
	checkpoint, err := core.DecodeSlashStateCheckpoint(raw)
	if err != nil {
		return nil, fmt.Errorf("slash state checkpoint: decode durable certificate: %w", err)
	}
	if err := verifySlashStateCheckpointCanonical(
		snapshot, checkpoint, genesis, activationHeight, committee, thresholdPPM,
	); err != nil {
		return nil, err
	}
	return &checkpoint, nil
}

func verifySlashStateCheckpointCanonical(
	snapshot *leveldb.Snapshot,
	checkpoint core.SlashStateCheckpoint,
	genesis crypto.Hash32,
	activationHeight uint64,
	committee []crypto.ValidatorPubKey,
	thresholdPPM uint32,
) error {
	getCanonical := func(height uint64) (crypto.Hash32, error) {
		raw, err := snapshot.Get(heightKey(height), nil)
		if err != nil || len(raw) != len(crypto.Hash32{}) {
			return crypto.Hash32{}, fmt.Errorf("slash state checkpoint: missing or malformed canonical hash at height %d: %v", height, err)
		}
		var hash crypto.Hash32
		copy(hash[:], raw)
		return hash, nil
	}
	canonicalGenesis, err := getCanonical(0)
	if err != nil || canonicalGenesis != genesis {
		return fmt.Errorf("slash state checkpoint: canonical genesis mismatch: %v", err)
	}
	tipHeightRaw, err := snapshot.Get(append(append([]byte(nil), prefixMeta...), []byte("tip/height")...), nil)
	if err != nil || len(tipHeightRaw) != 8 {
		return fmt.Errorf("slash state checkpoint: missing or malformed canonical tip height: %v", err)
	}
	tipHeight := binary.LittleEndian.Uint64(tipHeightRaw)
	tipHashRaw, err := snapshot.Get(append(append([]byte(nil), prefixMeta...), []byte("tip/hash")...), nil)
	if err != nil || len(tipHashRaw) != len(crypto.Hash32{}) {
		return fmt.Errorf("slash state checkpoint: missing or malformed canonical tip hash: %v", err)
	}
	canonicalTip, err := getCanonical(tipHeight)
	if err != nil || !bytes.Equal(tipHashRaw, canonicalTip[:]) {
		return fmt.Errorf("slash state checkpoint: tip metadata differs from canonical index: %v", err)
	}
	if checkpoint.Height > tipHeight {
		return fmt.Errorf("slash state checkpoint: activation parent is not canonical yet")
	}
	canonicalParent, err := getCanonical(checkpoint.Height)
	if err != nil || canonicalParent != checkpoint.BlockHash {
		return fmt.Errorf("slash state checkpoint: activation parent is not on the canonical chain: %v", err)
	}
	bodyRaw, err := snapshot.Get(append(append([]byte(nil), prefixBlock...), checkpoint.BlockHash[:]...), nil)
	if err != nil {
		return fmt.Errorf("slash state checkpoint: canonical parent body unavailable: %w", err)
	}
	parent, err := decodeStoredBlock(bodyRaw, checkpoint.BlockHash)
	if err != nil {
		return fmt.Errorf("slash state checkpoint: decode canonical parent body: %w", err)
	}
	if parent.Height != checkpoint.Height || parent.Hash != checkpoint.BlockHash {
		return fmt.Errorf("slash state checkpoint: canonical parent body identity mismatch")
	}
	if err := core.VerifySlashStateCheckpoint(
		checkpoint, genesis, activationHeight, canonicalParent, committee, thresholdPPM,
	); err != nil {
		return err
	}
	return nil
}

func slashStateCheckpointMetaKey(genesis crypto.Hash32, activationHeight uint64) []byte {
	key := make([]byte, len(prefixMeta)+len(slashStateCheckpointMetaPrefix)+32+8)
	offset := copy(key, prefixMeta)
	offset += copy(key[offset:], slashStateCheckpointMetaPrefix)
	copy(key[offset:], genesis[:])
	offset += 32
	binary.BigEndian.PutUint64(key[offset:], activationHeight)
	return key
}

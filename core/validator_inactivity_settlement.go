package core

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"sort"

	"github.com/aperod/aperod/crypto"
)

const (
	validatorInactivitySettlementMagic   = "IAP1"
	validatorInactivitySettlementVersion = byte(1)
	// MaxValidatorInactivitySettlementBatches bounds the wire batch count.
	MaxValidatorInactivitySettlementBatches = 4
)

func validateValidatorInactivityBlockIsolation(txs []Transaction) error {
	var eventID crypto.Hash32
	hasInactivity := false
	for i := range txs {
		if !txs[i].IsValidatorInactivitySettlement() {
			continue
		}
		payload, err := decodeValidatorInactivitySettlementTransaction(txs[i])
		if err != nil {
			return fmt.Errorf("inactivity settlement block tx[%d]: %w", i, err)
		}
		if hasInactivity && eventID != payload.EventID {
			return fmt.Errorf("inactivity settlement: only one validator event may settle per block")
		}
		hasInactivity = true
		eventID = payload.EventID
	}
	if !hasInactivity {
		return nil
	}
	for i := range txs {
		tx := &txs[i]
		if tx.IsStake() || tx.IsStakeSlashSettlement() ||
			tx.IsStakeSlashSettlementV2() {
			return fmt.Errorf("inactivity settlement: block tx[%d] changes stake alongside the leak debit", i)
		}
		if tx.IsValidatorInactivitySettlement() {
			payload, err := decodeValidatorInactivitySettlementTransaction(*tx)
			if err != nil || payload.EventID != eventID {
				return fmt.Errorf("inactivity settlement: mixed or invalid event at tx[%d]", i)
			}
		}
	}
	return nil
}

// ValidatorInactivitySettlementPayload commits one exact batch of an
// inactivity-leak debit. The score and epoch come from the canonical
// participation receipt, not from a local vote journal.
type ValidatorInactivitySettlementPayload struct {
	Genesis         crypto.Hash32
	EventID         crypto.Hash32
	ValidatorPub    crypto.ValidatorPubKey
	EpochEndHeight  uint64
	Score           uint64
	ExposureNAPR    uint64
	PenaltyNAPR     uint64
	BatchIndex      uint32
	BatchCount      uint32
	BatchBurnNAPR   uint64
	BatchRemainNAPR uint64
	SourceLots      []UTXOKey
}

// ValidatorInactivityEventID derives the chain-bound identity of one validator
// inactivity event from its genesis, validator key, epoch end, and score.
func ValidatorInactivityEventID(
	genesis crypto.Hash32,
	validator crypto.ValidatorPubKey,
	epochEndHeight, score uint64,
) (crypto.Hash32, error) {
	if genesis == (crypto.Hash32{}) || epochEndHeight == 0 || score == 0 {
		return crypto.Hash32{}, fmt.Errorf("inactivity event: genesis, epoch and score required")
	}
	if err := crypto.ValidateValidatorPublicKey(validator); err != nil {
		return crypto.Hash32{}, fmt.Errorf("inactivity event: invalid validator: %w", err)
	}
	var heightBytes, scoreBytes [8]byte
	binary.BigEndian.PutUint64(heightBytes[:], epochEndHeight)
	binary.BigEndian.PutUint64(scoreBytes[:], score)
	return crypto.HashBytes(
		[]byte("aperod/validator-inactivity-event/v1"),
		genesis[:], validator, heightBytes[:], scoreBytes[:],
	), nil
}

func validateValidatorInactivitySettlementPayload(p ValidatorInactivitySettlementPayload) error {
	if p.Genesis == (crypto.Hash32{}) || p.EpochEndHeight == 0 ||
		p.EpochEndHeight%EpochLength != EpochLength-1 || p.Score == 0 ||
		p.ExposureNAPR == 0 || p.PenaltyNAPR == 0 || p.PenaltyNAPR > p.ExposureNAPR {
		return fmt.Errorf("inactivity settlement: invalid chain, epoch, score, exposure, or penalty")
	}
	if err := crypto.ValidateValidatorPublicKey(p.ValidatorPub); err != nil {
		return fmt.Errorf("inactivity settlement: invalid validator: %w", err)
	}
	eventID, err := ValidatorInactivityEventID(p.Genesis, p.ValidatorPub, p.EpochEndHeight, p.Score)
	if err != nil || eventID != p.EventID {
		return fmt.Errorf("inactivity settlement: event identity mismatch")
	}
	if p.BatchCount == 0 || p.BatchCount > MaxValidatorInactivitySettlementBatches ||
		p.BatchIndex >= p.BatchCount ||
		len(p.SourceLots) == 0 || len(p.SourceLots) > MaxSlashSettlementBatchLots {
		return fmt.Errorf("inactivity settlement: invalid batch or source-lot count")
	}
	if p.BatchBurnNAPR > p.PenaltyNAPR {
		return fmt.Errorf("inactivity settlement: batch burn exceeds total penalty")
	}
	for i, key := range p.SourceLots {
		if key.TxHash == (crypto.Hash32{}) {
			return fmt.Errorf("inactivity settlement: zero source outpoint")
		}
		if i > 0 {
			prev := p.SourceLots[i-1]
			cmp := bytes.Compare(prev.TxHash[:], key.TxHash[:])
			if cmp > 0 || (cmp == 0 && prev.OutputIndex >= key.OutputIndex) {
				return fmt.Errorf("inactivity settlement: source outpoints must be strictly sorted")
			}
		}
	}
	return nil
}

// EncodeValidatorInactivitySettlementExtra returns the canonical fixed-width
// transaction payload. It contains no recipient field.
func EncodeValidatorInactivitySettlementExtra(p ValidatorInactivitySettlementPayload) ([]byte, error) {
	if err := validateValidatorInactivitySettlementPayload(p); err != nil {
		return nil, err
	}
	const headerSize = 4 + 1 + 32 + 32 + 32 + 8*6 + 4*2 + 2
	out := make([]byte, headerSize+len(p.SourceLots)*36)
	pos := 0
	copy(out[pos:pos+4], validatorInactivitySettlementMagic)
	pos += 4
	out[pos] = validatorInactivitySettlementVersion
	pos++
	copy(out[pos:pos+32], p.Genesis[:])
	pos += 32
	copy(out[pos:pos+32], p.EventID[:])
	pos += 32
	copy(out[pos:pos+32], p.ValidatorPub)
	pos += 32
	for _, value := range []uint64{
		p.EpochEndHeight, p.Score, p.ExposureNAPR, p.PenaltyNAPR,
		p.BatchBurnNAPR, p.BatchRemainNAPR,
	} {
		binary.BigEndian.PutUint64(out[pos:pos+8], value)
		pos += 8
	}
	binary.BigEndian.PutUint32(out[pos:pos+4], p.BatchIndex)
	pos += 4
	binary.BigEndian.PutUint32(out[pos:pos+4], p.BatchCount)
	pos += 4
	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(p.SourceLots))) // #nosec G115 -- source count is bounded to 16
	pos += 2
	for _, key := range p.SourceLots {
		copy(out[pos:pos+32], key.TxHash[:])
		pos += 32
		binary.BigEndian.PutUint32(out[pos:pos+4], key.OutputIndex)
		pos += 4
	}
	return out, nil
}

// DecodeValidatorInactivitySettlementExtra decodes and validates one canonical
// inactivity-settlement payload.
func DecodeValidatorInactivitySettlementExtra(raw []byte) (ValidatorInactivitySettlementPayload, error) {
	const headerSize = 4 + 1 + 32 + 32 + 32 + 8*6 + 4*2 + 2
	if len(raw) < headerSize || string(raw[:4]) != validatorInactivitySettlementMagic ||
		raw[4] != validatorInactivitySettlementVersion {
		return ValidatorInactivitySettlementPayload{}, fmt.Errorf("inactivity settlement: invalid prefix or truncated payload")
	}
	pos := 5
	var p ValidatorInactivitySettlementPayload
	copy(p.Genesis[:], raw[pos:pos+32])
	pos += 32
	copy(p.EventID[:], raw[pos:pos+32])
	pos += 32
	p.ValidatorPub = append(crypto.ValidatorPubKey(nil), raw[pos:pos+32]...)
	pos += 32
	values := []*uint64{
		&p.EpochEndHeight, &p.Score, &p.ExposureNAPR, &p.PenaltyNAPR,
		&p.BatchBurnNAPR, &p.BatchRemainNAPR,
	}
	for _, value := range values {
		*value = binary.BigEndian.Uint64(raw[pos : pos+8])
		pos += 8
	}
	p.BatchIndex = binary.BigEndian.Uint32(raw[pos : pos+4])
	pos += 4
	p.BatchCount = binary.BigEndian.Uint32(raw[pos : pos+4])
	pos += 4
	count := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if count == 0 || count > MaxSlashSettlementBatchLots ||
		len(raw)-pos != count*36 {
		return ValidatorInactivitySettlementPayload{}, fmt.Errorf("inactivity settlement: invalid source count or encoded length")
	}
	p.SourceLots = make([]UTXOKey, count)
	for i := range p.SourceLots {
		copy(p.SourceLots[i].TxHash[:], raw[pos:pos+32])
		pos += 32
		p.SourceLots[i].OutputIndex = binary.BigEndian.Uint32(raw[pos : pos+4])
		pos += 4
	}
	if err := validateValidatorInactivitySettlementPayload(p); err != nil {
		return ValidatorInactivitySettlementPayload{}, err
	}
	canonical, err := EncodeValidatorInactivitySettlementExtra(p)
	if err != nil || !bytes.Equal(canonical, raw) {
		return ValidatorInactivitySettlementPayload{}, fmt.Errorf("inactivity settlement: non-canonical encoding")
	}
	return p, nil
}

func decodeValidatorInactivitySettlementTransaction(
	tx Transaction,
) (ValidatorInactivitySettlementPayload, error) {
	if tx.Version != TxVersionValidatorInactivitySettlement ||
		len(tx.Inputs) != 0 || tx.Fee != 0 || tx.FeeCommit != (crypto.Commitment{}) ||
		len(tx.Signatures) != 0 || len(tx.CLSAGSignatures) != 0 || tx.AVM != nil {
		return ValidatorInactivitySettlementPayload{}, fmt.Errorf("inactivity settlement: non-canonical system transaction")
	}
	payload, err := DecodeValidatorInactivitySettlementExtra(tx.Extra)
	if err != nil {
		return ValidatorInactivitySettlementPayload{}, err
	}
	for i := range tx.Outputs {
		if i >= len(tx.RangeProofs) || tx.RangeProofs[i] == nil ||
			tx.RangeProofs[i].ValueCommit != tx.Outputs[i].AmountCommit {
			return ValidatorInactivitySettlementPayload{}, fmt.Errorf("inactivity settlement: output range proof mismatch")
		}
	}
	if len(tx.RangeProofs) != len(tx.Outputs) {
		return ValidatorInactivitySettlementPayload{}, fmt.Errorf("inactivity settlement: unused range proof")
	}
	return payload, nil
}

// BuildValidatorInactivitySettlementTxs creates the deterministic, owner-
// recoverable debit for every validator with one newly due epoch.
func (r *ValidatorRegistry) BuildValidatorInactivitySettlementTxs(height uint64) ([]Transaction, error) {
	if r == nil {
		return nil, fmt.Errorf("inactivity settlement builder: registry required")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.validatorPenaltyV2ActivationHeight == 0 ||
		r.validatorPenaltyV2Genesis == (crypto.Hash32{}) ||
		r.utxos == nil {
		return nil, fmt.Errorf("inactivity settlement builder: activation, chain and UTXO set required")
	}
	var txs []Transaction
	keys := make([]string, 0, len(r.validators))
	for key := range r.validators {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		entry := r.validators[key]
		if entry == nil || (entry.Status != ValidatorActive && entry.Status != ValidatorUnbonding) ||
			entry.InactivityPenaltyDueEpoch == 0 ||
			entry.InactivityPenaltyDueEpoch <= entry.LastInactivityPenaltyEpoch ||
			entry.InactivityScoreEpoch != entry.InactivityPenaltyDueEpoch ||
			entry.InactivityScore == 0 {
			continue
		}
		if entry.InactivityPenaltyDueEpoch >= math.MaxUint64/EpochLength {
			return nil, fmt.Errorf("inactivity settlement builder: epoch height overflows")
		}
		epochEnd := (entry.InactivityPenaltyDueEpoch+1)*EpochLength - 1
		if height != epochEnd+1 {
			return nil, fmt.Errorf("inactivity settlement builder: due epoch %d must settle in its following block", entry.InactivityPenaltyDueEpoch)
		}
		// Collateral without an owner recovery key cannot be partially burned.
		// Requiring a debit for it would stop block production for everyone.
		if _, _, err := inactivityPenaltyLots(entry); err != nil {
			continue
		}
		lots := append([]StakeCollateralLot(nil), entry.CollateralLots...)
		var exposure uint64
		for _, lot := range lots {
			if lot.MigrationVersion != 2 || lot.RecoveryOneTimePub == (crypto.Point32{}) {
				return nil, fmt.Errorf("inactivity settlement builder: collateral lacks owner-authorized V2 recovery")
			}
			if !r.utxos.IsStaked(lot.TxHash, lot.OutputIndex) {
				return nil, fmt.Errorf("inactivity settlement builder: collateral is not staked")
			}
			var carry uint64
			exposure, carry = bits.Add64(exposure, lot.Amount, 0)
			if carry != 0 {
				return nil, fmt.Errorf("inactivity settlement builder: exposure overflows")
			}
		}
		penalty := ValidatorInactivityPenaltyNAPR(exposure, entry.InactivityScore)
		if penalty == 0 {
			continue
		}
		eventID, err := ValidatorInactivityEventID(
			r.validatorPenaltyV2Genesis, entry.PubKey, epochEnd, entry.InactivityScore,
		)
		if err != nil {
			return nil, err
		}
		plannedExposure, cuts, err := planStakeCollateralPenaltyLots(lots, penalty)
		if err != nil || plannedExposure != exposure {
			return nil, fmt.Errorf("inactivity settlement builder: cannot allocate exact penalty")
		}
		batchCount, err := settlementBatchCount(len(cuts))
		if err != nil || batchCount > MaxValidatorInactivitySettlementBatches {
			return nil, fmt.Errorf("inactivity settlement builder: collateral exceeds the bounded batch limit")
		}
		for batchIndex := uint32(0); batchIndex < batchCount; batchIndex++ {
			start := int(batchIndex) * MaxSlashSettlementBatchLots
			end := start + MaxSlashSettlementBatchLots
			if end > len(cuts) {
				end = len(cuts)
			}
			batchCuts := cuts[start:end]
			payload := ValidatorInactivitySettlementPayload{
				Genesis: r.validatorPenaltyV2Genesis, EventID: eventID,
				ValidatorPub:   append(crypto.ValidatorPubKey(nil), entry.PubKey...),
				EpochEndHeight: epochEnd, Score: entry.InactivityScore,
				ExposureNAPR: exposure, PenaltyNAPR: penalty,
				BatchIndex: batchIndex, BatchCount: batchCount,
			}
			outputs := make([]Output, 0, len(batchCuts))
			rangeProofs := make([]*crypto.RangeProof, 0, len(batchCuts))
			for _, cut := range batchCuts {
				source := UTXOKey{TxHash: cut.lot.TxHash, OutputIndex: cut.lot.OutputIndex}
				payload.SourceLots = append(payload.SourceLots, source)
				payload.BatchBurnNAPR, err = checkedPenaltyAdd(payload.BatchBurnNAPR, cut.burn)
				if err != nil {
					return nil, err
				}
				payload.BatchRemainNAPR, err = checkedPenaltyAdd(payload.BatchRemainNAPR, cut.remaining)
				if err != nil {
					return nil, err
				}
				if cut.remaining == 0 {
					continue
				}
				outPub, err := StakeCollateralSlashOutputPublicV2(
					cut.lot.RecoveryOneTimePub, eventID, source.TxHash, source.OutputIndex,
				)
				if err != nil {
					return nil, err
				}
				txPub, err := StakeCollateralSlashOutputTxPubKeyV1(
					payload.Genesis, eventID, source.TxHash, source.OutputIndex,
				)
				if err != nil {
					return nil, err
				}
				blind, err := StakeCollateralSlashOutputBlindV1(
					payload.Genesis, eventID, source.TxHash, source.OutputIndex,
				)
				if err != nil {
					return nil, err
				}
				binding, commitment, err := crypto.CreateAmountBinding(cut.remaining, blind, outPub)
				if err != nil {
					return nil, err
				}
				rangeProof, err := crypto.ProveRange(cut.remaining, blind)
				if err != nil {
					return nil, err
				}
				outputs = append(outputs, Output{
					OneTimePub: outPub, TxPubKey: txPub,
					AmountCommit: commitment, AmountBinding: binding,
				})
				rangeProofs = append(rangeProofs, rangeProof)
			}
			extra, err := EncodeValidatorInactivitySettlementExtra(payload)
			if err != nil {
				return nil, err
			}
			txs = append(txs, Transaction{
				Version: TxVersionValidatorInactivitySettlement,
				Outputs: outputs, RangeProofs: rangeProofs, Extra: extra,
			})
		}
	}
	return txs, nil
}

// BuildValidatorInactivitySettlementTxsAfterReceipt previews the canonical
// parent-bound receipt on an isolated registry copy before constructing the
// system debits that must accompany its epoch transition.
func (r *ValidatorRegistry) BuildValidatorInactivitySettlementTxsAfterReceipt(
	receipt Transaction,
	height uint64,
) ([]Transaction, error) {
	if r == nil {
		return nil, fmt.Errorf("inactivity settlement preview: registry required")
	}
	r.mu.RLock()
	snapshot := RegistrySnapshot{
		Validators:     deepCopyValidators(r.validators),
		DynamicMinNAPR: r.dynamicMinNAPR,
		SlashedEvents:  encodeSlashedEventsSnapshot(r.slashedEvents),
	}
	activation := r.validatorPenaltyV2ActivationHeight
	genesis := r.validatorPenaltyV2Genesis
	utxos := r.utxos
	r.mu.RUnlock()
	preview := NewValidatorRegistry()
	preview.RestoreFromSnapshot(snapshot)
	preview.validatorPenaltyV2ActivationHeight = activation
	preview.validatorPenaltyV2Genesis = genesis
	preview.utxos = utxos
	preview.mu.Lock()
	err := preview.applyFinalityParticipationLocked(receipt, height)
	preview.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("inactivity settlement preview: %w", err)
	}
	return preview.BuildValidatorInactivitySettlementTxs(height)
}

func inactivityPenaltyLots(entry *ValidatorEntry) ([]StakeCollateralLot, uint64, error) {
	if entry == nil || entry.Seeded || !entry.StakeDepositIndexComplete ||
		len(entry.CollateralLots) == 0 {
		return nil, 0, fmt.Errorf("inactivity settlement: complete real collateral required")
	}
	if len(entry.CollateralLots) > MaxValidatorInactivitySettlementBatches*MaxSlashSettlementBatchLots {
		return nil, 0, fmt.Errorf("inactivity settlement: retained collateral exceeds the bounded batch limit")
	}
	lots := append([]StakeCollateralLot(nil), entry.CollateralLots...)
	var exposure uint64
	for _, lot := range lots {
		if lot.TxHash == (crypto.Hash32{}) || lot.Amount == 0 ||
			lot.MigrationVersion != 2 || lot.RecoveryOneTimePub == (crypto.Point32{}) {
			return nil, 0, fmt.Errorf("inactivity settlement: malformed or non-owner-recoverable collateral")
		}
		var carry uint64
		exposure, carry = bits.Add64(exposure, lot.Amount, 0)
		if carry != 0 {
			return nil, 0, fmt.Errorf("inactivity settlement: collateral exposure overflows")
		}
	}
	return lots, exposure, nil
}

func validateValidatorInactivityOutputs(
	payload ValidatorInactivitySettlementPayload,
	tx Transaction,
	cuts []stakeCollateralLotSlashCut,
) error {
	expectedOutputs := 0
	for _, cut := range cuts {
		if cut.remaining > 0 {
			expectedOutputs++
		}
	}
	if len(tx.Outputs) != expectedOutputs || len(tx.RangeProofs) != expectedOutputs {
		return fmt.Errorf("inactivity settlement: replacement output count mismatch")
	}
	outputIndex := 0
	for _, cut := range cuts {
		if cut.remaining == 0 {
			continue
		}
		key := UTXOKey{TxHash: cut.lot.TxHash, OutputIndex: cut.lot.OutputIndex}
		outPub, err := StakeCollateralSlashOutputPublicV2(
			cut.lot.RecoveryOneTimePub, payload.EventID, key.TxHash, key.OutputIndex,
		)
		if err != nil {
			return err
		}
		txPub, err := StakeCollateralSlashOutputTxPubKeyV1(
			payload.Genesis, payload.EventID, key.TxHash, key.OutputIndex,
		)
		if err != nil {
			return err
		}
		blind, err := StakeCollateralSlashOutputBlindV1(
			payload.Genesis, payload.EventID, key.TxHash, key.OutputIndex,
		)
		if err != nil {
			return err
		}
		commitment, err := crypto.Commit(cut.remaining, blind)
		if err != nil {
			return err
		}
		out := tx.Outputs[outputIndex]
		if out.OneTimePub != outPub || out.TxPubKey != txPub ||
			out.AmountCommit != commitment ||
			tx.RangeProofs[outputIndex] == nil ||
			tx.RangeProofs[outputIndex].ValueCommit != commitment {
			return fmt.Errorf("inactivity settlement: output %d is not the exact owner-recoverable remainder", outputIndex)
		}
		validBinding, err := crypto.VerifyAmountBinding(
			out.AmountCommit, out.OneTimePub, out.AmountBinding,
		)
		if err != nil || !validBinding {
			return fmt.Errorf("inactivity settlement: output %d amount binding is invalid", outputIndex)
		}
		outputIndex++
	}
	return nil
}

func (r *ValidatorRegistry) validateValidatorInactivitySettlement(
	tx Transaction,
	height uint64,
	entry *ValidatorEntry,
	existing *SlashedEventRecord,
	utxos *UTXOSet,
) (ValidatorInactivitySettlementPayload, []stakeCollateralLotSlashCut, []StakeCollateralLot, error) {
	fail := func(reason string) (ValidatorInactivitySettlementPayload, []stakeCollateralLotSlashCut, []StakeCollateralLot, error) {
		return ValidatorInactivitySettlementPayload{}, nil, nil,
			fmt.Errorf("inactivity settlement: %s", reason)
	}
	payload, err := decodeValidatorInactivitySettlementTransaction(tx)
	if err != nil {
		return ValidatorInactivitySettlementPayload{}, nil, nil, err
	}
	if r.validatorPenaltyV2ActivationHeight == 0 || height < r.validatorPenaltyV2ActivationHeight ||
		payload.Genesis != r.validatorPenaltyV2Genesis || entry == nil || utxos == nil ||
		(entry.Status != ValidatorActive && entry.Status != ValidatorUnbonding) ||
		entry.InactivityPenaltyDueEpoch == 0 ||
		entry.InactivityPenaltyDueEpoch <= entry.LastInactivityPenaltyEpoch ||
		entry.InactivityScoreEpoch != entry.InactivityPenaltyDueEpoch ||
		payload.Score != entry.InactivityScore {
		return fail("validator is not due for an active canonical inactivity debit")
	}
	if entry.InactivityPenaltyDueEpoch >= math.MaxUint64/EpochLength {
		return fail("due epoch height overflows")
	}
	epochEnd := (entry.InactivityPenaltyDueEpoch+1)*EpochLength - 1
	if height != epochEnd+1 || payload.EpochEndHeight != epochEnd {
		return fail("settlement is not in the block immediately after its scored epoch")
	}
	eventID, err := ValidatorInactivityEventID(
		payload.Genesis, entry.PubKey, payload.EpochEndHeight, payload.Score,
	)
	if err != nil || eventID != payload.EventID ||
		!bytes.Equal(payload.ValidatorPub, entry.PubKey) {
		return fail("inactivity event identity mismatch")
	}
	if existing != nil {
		if !existing.InactivityPenalty || existing.Completed ||
			existing.EventID != payload.EventID ||
			existing.InactivityEpoch != payload.EpochEndHeight ||
			existing.InactivityScore != payload.Score ||
			existing.ExposureNAPR != payload.ExposureNAPR ||
			existing.TotalBurnNAPR != payload.PenaltyNAPR ||
			existing.CompletedBatches != payload.BatchIndex ||
			existing.TotalBatches != payload.BatchCount {
			return fail("inactivity event replay fence or batch progress mismatch")
		}
	}
	lots, exposure, err := inactivityPenaltyLots(entry)
	if err != nil {
		return ValidatorInactivitySettlementPayload{}, nil, nil, err
	}
	if existing != nil {
		lots = append([]StakeCollateralLot(nil), existing.OriginalLots...)
		exposure, err = sumStakeCollateralLots(lots)
		if err != nil {
			return ValidatorInactivitySettlementPayload{}, nil, nil, err
		}
	}
	penalty := ValidatorInactivityPenaltyNAPR(exposure, payload.Score)
	if payload.ExposureNAPR != exposure || payload.PenaltyNAPR != penalty || penalty == 0 {
		return fail("exposure or deterministic score-based penalty mismatch")
	}
	plannedExposure, cuts, err := planStakeCollateralPenaltyLots(lots, penalty)
	if err != nil || plannedExposure != exposure {
		return fail("cannot allocate exact inactivity penalty")
	}
	batchCount, err := settlementBatchCount(len(cuts))
	if err != nil || batchCount > MaxValidatorInactivitySettlementBatches {
		return fail("retained collateral exceeds the bounded batch limit")
	}
	if payload.BatchCount != batchCount {
		return fail("inactivity batch count mismatch")
	}
	start := int(payload.BatchIndex) * MaxSlashSettlementBatchLots
	end := start + MaxSlashSettlementBatchLots
	if end > len(cuts) {
		end = len(cuts)
	}
	batchCuts := cuts[start:end]
	if len(payload.SourceLots) != len(batchCuts) {
		return fail("inactivity source lot count mismatch")
	}
	var batchBurn, batchRemaining uint64
	for i, cut := range batchCuts {
		key := UTXOKey{TxHash: cut.lot.TxHash, OutputIndex: cut.lot.OutputIndex}
		if payload.SourceLots[i] != key || !utxos.IsStaked(key.TxHash, key.OutputIndex) {
			return fail("inactivity source is not the expected retained staked lot")
		}
		batchBurn, err = checkedPenaltyAdd(batchBurn, cut.burn)
		if err != nil {
			return fail("inactivity batch burn overflows")
		}
		batchRemaining, err = checkedPenaltyAdd(batchRemaining, cut.remaining)
		if err != nil {
			return fail("inactivity batch remainder overflows")
		}
	}
	if payload.BatchBurnNAPR != batchBurn || payload.BatchRemainNAPR != batchRemaining {
		return fail("inactivity batch totals mismatch")
	}
	if err := validateValidatorInactivityOutputs(payload, tx, batchCuts); err != nil {
		return ValidatorInactivitySettlementPayload{}, nil, nil, err
	}
	return payload, batchCuts, lots, nil
}

func inactivityReplacementLots(
	tx Transaction,
	height uint64,
	payload ValidatorInactivitySettlementPayload,
	cuts []stakeCollateralLotSlashCut,
) ([]StakeCollateralLot, []UTXOKey, error) {
	txHash := tx.Hash()
	var replacements []StakeCollateralLot
	var keys []UTXOKey
	var outputIndex uint32
	for _, cut := range cuts {
		if cut.remaining == 0 {
			continue
		}
		key := UTXOKey{TxHash: cut.lot.TxHash, OutputIndex: cut.lot.OutputIndex}
		recovery, err := StakeCollateralSlashOutputPublicV2(
			cut.lot.RecoveryOneTimePub, payload.EventID, key.TxHash, key.OutputIndex,
		)
		if err != nil {
			return nil, nil, err
		}
		blind, err := StakeCollateralSlashOutputBlindV1(
			payload.Genesis, payload.EventID, key.TxHash, key.OutputIndex,
		)
		if err != nil {
			return nil, nil, err
		}
		replacements = append(replacements, StakeCollateralLot{
			TxHash: txHash, OutputIndex: outputIndex, Amount: cut.remaining,
			Blind: blind, DepositHeight: cut.lot.DepositHeight,
			MigrationVersion: 2, RecoveryOneTimePub: recovery, MigrationHeight: height,
		})
		keys = append(keys, UTXOKey{TxHash: txHash, OutputIndex: outputIndex})
		outputIndex++
	}
	if int(outputIndex) != len(tx.Outputs) {
		return nil, nil, fmt.Errorf("inactivity settlement: replacement output count mismatch")
	}
	return replacements, keys, nil
}

func finalizeValidatorInactivitySettlement(
	entry *ValidatorEntry,
	record *SlashedEventRecord,
) error {
	if entry == nil || record == nil || !record.InactivityPenalty ||
		record.CompletedBatches != record.TotalBatches ||
		record.SettledBurnNAPR != record.TotalBurnNAPR ||
		entry.InactivityPenaltyDueEpoch == 0 ||
		entry.InactivityPenaltyDueEpoch != record.InactivityEpoch/EpochLength {
		return fmt.Errorf("inactivity settlement: incomplete or mismatched epoch event")
	}
	settled := make(map[UTXOKey]struct{}, len(record.SettledLots))
	for _, key := range record.SettledLots {
		if _, duplicate := settled[key]; duplicate {
			return fmt.Errorf("inactivity settlement: source outpoint settled twice")
		}
		settled[key] = struct{}{}
	}
	remaining := make([]StakeCollateralLot, 0, len(entry.CollateralLots))
	found := 0
	for _, lot := range entry.CollateralLots {
		key := UTXOKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex}
		if _, consumed := settled[key]; consumed {
			found++
			continue
		}
		remaining = append(remaining, lot)
	}
	if found != len(settled) {
		return fmt.Errorf("inactivity settlement: spent sources differ from validator collateral")
	}
	remaining = append(remaining, record.ReplacementLots...)
	sort.Slice(remaining, func(i, j int) bool {
		if remaining[i].DepositHeight != remaining[j].DepositHeight {
			return remaining[i].DepositHeight < remaining[j].DepositHeight
		}
		if c := bytes.Compare(remaining[i].TxHash[:], remaining[j].TxHash[:]); c != 0 {
			return c < 0
		}
		return remaining[i].OutputIndex < remaining[j].OutputIndex
	})
	sourceExposure, err := sumStakeCollateralLots(record.OriginalLots)
	if err != nil || sourceExposure != record.ExposureNAPR ||
		record.TotalBurnNAPR > sourceExposure {
		return fmt.Errorf("inactivity settlement: source exposure is inconsistent")
	}
	claimsExposure, after, err := planValidatorPenaltyClaims(entry, record.TotalBurnNAPR)
	if err != nil || claimsExposure != sourceExposure ||
		record.TotalBurnNAPR > claimsExposure {
		return fmt.Errorf("inactivity settlement: validator claims do not match retained collateral")
	}
	remainder, err := sumStakeCollateralLots(record.ReplacementLots)
	if err != nil || remainder != sourceExposure-record.TotalBurnNAPR {
		return fmt.Errorf("inactivity settlement: owner-recoverable remainder does not match debit")
	}
	entry.CollateralLots = remaining
	entry.StakeNAPR = after.StakeNAPR
	entry.UnbondingQueue = after.UnbondingQueue
	entry.MaturedUnbondingQueue = after.MaturedUnbondingQueue
	entry.LastInactivityPenaltyEpoch = record.InactivityEpoch / EpochLength
	entry.InactivityPenaltyDueEpoch = 0
	record.Completed = true
	return nil
}

func (r *ValidatorRegistry) applyValidatorInactivitySettlementLocked(
	tx Transaction,
	height uint64,
) ([]*UTXO, []UTXOKey, error) {
	payload, err := decodeValidatorInactivitySettlementTransaction(tx)
	if err != nil {
		return nil, nil, err
	}
	key := payload.ValidatorPub.Hex()
	entry := r.validators[key]
	existing := r.slashedEvents[payload.EventID]
	payload, cuts, originalLots, err := r.validateValidatorInactivitySettlement(
		tx, height, entry, existing, r.utxos,
	)
	if err != nil {
		return nil, nil, err
	}
	replacements, replacementKeys, err := inactivityReplacementLots(tx, height, payload, cuts)
	if err != nil {
		return nil, nil, err
	}
	images := make([]crypto.KeyImage, 0, len(cuts))
	seen := make(map[crypto.KeyImage]struct{}, len(cuts))
	for _, cut := range cuts {
		if cut.lot.OwnerKeyImage == (crypto.KeyImage{}) {
			continue
		}
		if _, duplicate := seen[cut.lot.OwnerKeyImage]; duplicate {
			return nil, nil, fmt.Errorf("inactivity settlement: duplicate owner key image")
		}
		seen[cut.lot.OwnerKeyImage] = struct{}{}
		images = append(images, cut.lot.OwnerKeyImage)
	}
	nextRecord := cloneSlashedEventRecord(existing)
	if nextRecord == nil {
		nextRecord = &SlashedEventRecord{
			EventID: payload.EventID, Genesis: payload.Genesis,
			ValidatorPub:  append(crypto.ValidatorPubKey(nil), payload.ValidatorPub...),
			OffenseHeight: payload.EpochEndHeight, InclusionHeight: height,
			ExposureNAPR: payload.ExposureNAPR, TotalBurnNAPR: payload.PenaltyNAPR,
			TotalBatches: payload.BatchCount, InactivityPenalty: true,
			InactivityEpoch: payload.EpochEndHeight, InactivityScore: payload.Score,
			OriginalLots: append([]StakeCollateralLot(nil), originalLots...),
		}
	}
	nextRecord.SettledBurnNAPR, err = checkedPenaltyAdd(nextRecord.SettledBurnNAPR, payload.BatchBurnNAPR)
	if err != nil || nextRecord.CompletedBatches == math.MaxUint32 {
		return nil, nil, fmt.Errorf("inactivity settlement: batch progress overflow")
	}
	nextRecord.CompletedBatches++
	nextRecord.SettledLots = append(nextRecord.SettledLots, payload.SourceLots...)
	nextRecord.ReplacementLots = append(nextRecord.ReplacementLots, replacements...)
	nextEntry := cloneValidatorEntry(entry)
	if nextRecord.CompletedBatches == nextRecord.TotalBatches {
		if err := finalizeValidatorInactivitySettlement(nextEntry, nextRecord); err != nil {
			return nil, nil, err
		}
	}
	imageStart := len(r.insertedCollateralImages)
	undoNewImages := func() {
		for _, image := range r.insertedCollateralImages[imageStart:] {
			r.utxos.unmarkCollateralKeyImage(image)
		}
		r.insertedCollateralImages = r.insertedCollateralImages[:imageStart]
	}
	if err := r.burnCollateralKeyImagesLocked(images); err != nil {
		undoNewImages()
		return nil, nil, err
	}
	consumed, err := r.utxos.ReplaceStakedCollateralBatch(payload.SourceLots, replacementKeys)
	if err != nil {
		undoNewImages()
		return nil, nil, fmt.Errorf("inactivity settlement: atomic source replacement: %w", err)
	}
	if len(consumed) != len(payload.SourceLots) {
		undoNewImages()
		for _, u := range consumed {
			r.utxos.RestoreStakedFromSlash(u)
		}
		for _, replacement := range replacementKeys {
			r.utxos.UnmarkStaked(replacement.TxHash, replacement.OutputIndex)
		}
		return nil, nil, fmt.Errorf("inactivity settlement: incomplete source replacement")
	}
	r.slashedEvents[payload.EventID] = nextRecord
	if nextRecord.Completed {
		r.validators[key] = nextEntry
	}
	return consumed, replacementKeys, nil
}

func completeZeroOrRequireInactivitySettlement(
	entries map[string]*ValidatorEntry,
	events map[crypto.Hash32]*SlashedEventRecord,
	genesis crypto.Hash32,
) error {
	for _, entry := range entries {
		if entry == nil || entry.InactivityPenaltyDueEpoch == 0 ||
			entry.InactivityPenaltyDueEpoch <= entry.LastInactivityPenaltyEpoch {
			continue
		}
		// Unrecoverable collateral has no possible debit; close the due epoch.
		var penalty uint64
		if _, exposure, err := inactivityPenaltyLots(entry); err == nil {
			penalty = ValidatorInactivityPenaltyNAPR(exposure, entry.InactivityScore)
		}
		if penalty == 0 {
			entry.LastInactivityPenaltyEpoch = entry.InactivityPenaltyDueEpoch
			entry.InactivityPenaltyDueEpoch = 0
			continue
		}
		epoch := (entry.InactivityPenaltyDueEpoch+1)*EpochLength - 1
		eventID, err := ValidatorInactivityEventID(genesis, entry.PubKey, epoch, entry.InactivityScore)
		if err != nil {
			return err
		}
		record := events[eventID]
		if record == nil || !record.InactivityPenalty || !record.Completed ||
			record.TotalBurnNAPR != penalty || record.InactivityEpoch != epoch {
			return fmt.Errorf("inactivity settlement: due epoch %d for %s has no canonical completed debit",
				entry.InactivityPenaltyDueEpoch, entry.PubKey.Hex())
		}
	}
	return nil
}

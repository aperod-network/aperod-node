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
	stakeSlashSettlementMagicV2   = "SSL2"
	stakeSlashSettlementVersionV2 = byte(2)

	// StakeSlashPenaltyStageBase identifies the offense-specific base penalty.
	StakeSlashPenaltyStageBase = byte(1)
	// StakeSlashPenaltyStageCorrelation identifies the later correlation penalty.
	StakeSlashPenaltyStageCorrelation = byte(2)
)

func validateStakeSlashCorrelationBlockIsolation(txs []Transaction) error {
	var eventID crypto.Hash32
	hasCorrelation := false
	for i := range txs {
		if !txs[i].IsStakeSlashSettlementV2() {
			continue
		}
		payload, err := decodeStakeSlashSettlementTransactionV2(txs[i])
		if err != nil {
			return fmt.Errorf("stake slash settlement v2 block tx[%d]: %w", i, err)
		}
		if payload.Stage != StakeSlashPenaltyStageCorrelation {
			if hasCorrelation {
				return fmt.Errorf("stake slash correlation v2: cannot mix penalty stages in one block")
			}
			continue
		}
		if hasCorrelation && payload.EventID != eventID {
			return fmt.Errorf("stake slash correlation v2: only one event may settle per block")
		}
		hasCorrelation = true
		eventID = payload.EventID
	}
	if !hasCorrelation {
		return nil
	}
	for i := range txs {
		tx := &txs[i]
		if tx.IsStake() || tx.IsStakeSlashSettlement() ||
			tx.IsValidatorInactivitySettlement() {
			return fmt.Errorf("stake slash correlation v2: block tx[%d] changes stake alongside correlation", i)
		}
		if tx.IsStakeSlashSettlementV2() {
			payload, err := decodeStakeSlashSettlementTransactionV2(*tx)
			if err != nil || payload.Stage != StakeSlashPenaltyStageCorrelation ||
				payload.EventID != eventID {
				return fmt.Errorf("stake slash correlation v2: mixed or invalid event at tx[%d]", i)
			}
		}
	}
	return nil
}

// StakeSlashSettlementPayloadV2 carries one batch of a versioned double-block
// slash settlement. Unlike V1, its amount is supplied by the stage-specific
// consensus formula and is never inferred as a fixed percentage.
type StakeSlashSettlementPayloadV2 struct {
	Stage                        byte
	Genesis                      crypto.Hash32
	EventID                      crypto.Hash32
	OffenseHeight                uint64
	ValidatorPub                 crypto.ValidatorPubKey
	SlashProof                   SlashBlockProof
	BatchIndex                   uint32
	BatchCount                   uint32
	ExposureNAPR                 uint64
	TotalBurnNAPR                uint64
	BatchBurnNAPR                uint64
	BatchRemainingNAPR           uint64
	SourceLots                   []UTXOKey
	CorrelationWindowStartHeight uint64
	CorrelationWindowEndHeight   uint64
	TotalSlashedNAPR             uint64
	TotalActiveNAPR              uint64
	CorrelationPenaltyNAPR       uint64
}

// IsStakeSlashSettlementExtraV2 reports whether extra carries the V2 magic.
func IsStakeSlashSettlementExtraV2(extra []byte) bool {
	return len(extra) >= 5 && string(extra[:4]) == stakeSlashSettlementMagicV2 &&
		extra[4] == stakeSlashSettlementVersionV2
}

func (p StakeSlashSettlementPayloadV2) legacyFields() StakeSlashSettlementPayloadV1 {
	return StakeSlashSettlementPayloadV1{
		Genesis:            p.Genesis,
		EventID:            p.EventID,
		OffenseHeight:      p.OffenseHeight,
		ValidatorPub:       append(crypto.ValidatorPubKey(nil), p.ValidatorPub...),
		SlashProof:         p.SlashProof,
		BatchIndex:         p.BatchIndex,
		BatchCount:         p.BatchCount,
		ExposureNAPR:       p.ExposureNAPR,
		TotalBurnNAPR:      p.TotalBurnNAPR,
		BatchBurnNAPR:      p.BatchBurnNAPR,
		BatchRemainingNAPR: p.BatchRemainingNAPR,
		SourceLots:         append([]UTXOKey(nil), p.SourceLots...),
	}
}

// EncodeStakeSlashSettlementExtraV2 uses the V1 fixed-width field codec under
// a distinct V2 prefix and adds an explicit penalty stage. V1's legacy
// settlement validator never accepts this prefix or transaction version.
func EncodeStakeSlashSettlementExtraV2(p StakeSlashSettlementPayloadV2) ([]byte, error) {
	if p.Stage != StakeSlashPenaltyStageBase && p.Stage != StakeSlashPenaltyStageCorrelation {
		return nil, fmt.Errorf("stake slash settlement v2: invalid penalty stage %d", p.Stage)
	}
	if p.Stage == StakeSlashPenaltyStageBase &&
		(p.CorrelationWindowStartHeight != 0 || p.CorrelationWindowEndHeight != 0 ||
			p.TotalSlashedNAPR != 0 || p.TotalActiveNAPR != 0 || p.CorrelationPenaltyNAPR != 0) {
		return nil, fmt.Errorf("stake slash settlement v2: base stage cannot carry correlation totals")
	}
	if p.Stage == StakeSlashPenaltyStageCorrelation &&
		(p.CorrelationWindowEndHeight <= p.CorrelationWindowStartHeight ||
			p.TotalSlashedNAPR == 0 || p.TotalActiveNAPR == 0 ||
			p.CorrelationPenaltyNAPR != p.TotalBurnNAPR) {
		return nil, fmt.Errorf("stake slash settlement v2: invalid correlation snapshot")
	}
	fields, err := EncodeStakeSlashSettlementExtraV1(p.legacyFields())
	if err != nil {
		return nil, fmt.Errorf("stake slash settlement v2: %w", err)
	}
	const correlationSnapshotSize = 5 * 8
	out := make([]byte, 6)
	copy(out[:4], stakeSlashSettlementMagicV2)
	out[4] = stakeSlashSettlementVersionV2
	out[5] = p.Stage
	out = append(out, fields[5:]...)
	var correlationSnapshot [correlationSnapshotSize]byte
	pos := 0
	for _, value := range []uint64{
		p.CorrelationWindowStartHeight, p.CorrelationWindowEndHeight,
		p.TotalSlashedNAPR, p.TotalActiveNAPR, p.CorrelationPenaltyNAPR,
	} {
		binary.BigEndian.PutUint64(correlationSnapshot[pos:pos+8], value)
		pos += 8
	}
	out = append(out, correlationSnapshot[:]...)
	return out, nil
}

// DecodeStakeSlashSettlementExtraV2 accepts only the canonical V2 stage prefix
// and exact fixed-width payload.
func DecodeStakeSlashSettlementExtraV2(raw []byte) (StakeSlashSettlementPayloadV2, error) {
	if len(raw) < 6 || !IsStakeSlashSettlementExtraV2(raw) {
		return StakeSlashSettlementPayloadV2{}, fmt.Errorf("stake slash settlement v2: invalid prefix or truncated payload")
	}
	stage := raw[5]
	if stage != StakeSlashPenaltyStageBase && stage != StakeSlashPenaltyStageCorrelation {
		return StakeSlashSettlementPayloadV2{}, fmt.Errorf("stake slash settlement v2: invalid penalty stage %d", stage)
	}
	const correlationSnapshotSize = 5 * 8
	if len(raw) < 6+correlationSnapshotSize {
		return StakeSlashSettlementPayloadV2{}, fmt.Errorf("stake slash settlement v2: truncated correlation snapshot")
	}
	v1raw := make([]byte, 5)
	copy(v1raw[:4], stakeSlashSettlementMagicV1)
	v1raw[4] = stakeSlashSettlementVersionV1
	v1raw = append(v1raw, raw[6:len(raw)-correlationSnapshotSize]...)
	fields, err := DecodeStakeSlashSettlementExtraV1(v1raw)
	if err != nil {
		return StakeSlashSettlementPayloadV2{}, fmt.Errorf("stake slash settlement v2: %w", err)
	}
	pos := len(raw) - correlationSnapshotSize
	correlationValues := [5]uint64{}
	for i := range correlationValues {
		correlationValues[i] = binary.BigEndian.Uint64(raw[pos : pos+8])
		pos += 8
	}
	payload := StakeSlashSettlementPayloadV2{
		Stage:                        stage,
		Genesis:                      fields.Genesis,
		EventID:                      fields.EventID,
		OffenseHeight:                fields.OffenseHeight,
		ValidatorPub:                 fields.ValidatorPub,
		SlashProof:                   fields.SlashProof,
		BatchIndex:                   fields.BatchIndex,
		BatchCount:                   fields.BatchCount,
		ExposureNAPR:                 fields.ExposureNAPR,
		TotalBurnNAPR:                fields.TotalBurnNAPR,
		BatchBurnNAPR:                fields.BatchBurnNAPR,
		BatchRemainingNAPR:           fields.BatchRemainingNAPR,
		SourceLots:                   fields.SourceLots,
		CorrelationWindowStartHeight: correlationValues[0],
		CorrelationWindowEndHeight:   correlationValues[1],
		TotalSlashedNAPR:             correlationValues[2],
		TotalActiveNAPR:              correlationValues[3],
		CorrelationPenaltyNAPR:       correlationValues[4],
	}
	if stage == StakeSlashPenaltyStageBase &&
		(payload.CorrelationWindowStartHeight != 0 || payload.CorrelationWindowEndHeight != 0 ||
			payload.TotalSlashedNAPR != 0 || payload.TotalActiveNAPR != 0 ||
			payload.CorrelationPenaltyNAPR != 0) {
		return StakeSlashSettlementPayloadV2{}, fmt.Errorf("stake slash settlement v2: base stage has correlation totals")
	}
	if stage == StakeSlashPenaltyStageCorrelation &&
		(payload.CorrelationWindowEndHeight <= payload.CorrelationWindowStartHeight ||
			payload.TotalSlashedNAPR == 0 || payload.TotalActiveNAPR == 0 ||
			payload.CorrelationPenaltyNAPR != payload.TotalBurnNAPR) {
		return StakeSlashSettlementPayloadV2{}, fmt.Errorf("stake slash settlement v2: invalid correlation snapshot")
	}
	return payload, nil
}

func decodeStakeSlashSettlementTransactionV2(tx Transaction) (StakeSlashSettlementPayloadV2, error) {
	if tx.Version != TxVersionStakeSlashSettlementV2 || len(tx.Inputs) != 0 ||
		tx.Fee != 0 || tx.FeeCommit != (crypto.Commitment{}) ||
		len(tx.Signatures) != 0 || len(tx.CLSAGSignatures) != 0 || tx.AVM != nil {
		return StakeSlashSettlementPayloadV2{}, fmt.Errorf("stake slash settlement v2: non-canonical transaction envelope")
	}
	payload, err := DecodeStakeSlashSettlementExtraV2(tx.Extra)
	if err != nil {
		return StakeSlashSettlementPayloadV2{}, err
	}
	if len(tx.Outputs) > MaxSlashSettlementBatchLots ||
		len(tx.Outputs) > len(payload.SourceLots) || len(tx.RangeProofs) != len(tx.Outputs) {
		return StakeSlashSettlementPayloadV2{}, fmt.Errorf("stake slash settlement v2: invalid output or range-proof count")
	}
	for i, out := range tx.Outputs {
		if out.AmountBinding == nil || out.EncAmount != ([8]byte{}) ||
			tx.RangeProofs[i] == nil {
			return StakeSlashSettlementPayloadV2{}, fmt.Errorf("stake slash settlement v2: output %d is not amount-bound", i)
		}
	}
	return payload, nil
}

// BuildStakeSlashBaseSettlementTxsV2 creates deterministic V2 batches from a
// previously verified proof and its exact inclusion-parent collateral view.
// It only constructs transactions; consensus validation and state application
// remain separate operations.
func BuildStakeSlashBaseSettlementTxsV2(
	proof VerifiedSlashBlockProof,
	retained *RetainedSlashCollateralState,
	utxos *UTXOSet,
) ([]Transaction, error) {
	if !proof.FullBodiesVerified() {
		return nil, fmt.Errorf("stake slash settlement v2 builder: full candidate bodies were not authenticated by historical replay")
	}
	if retained == nil || utxos == nil || proof.eventID == (crypto.Hash32{}) ||
		proof.genesis == (crypto.Hash32{}) || proof.inclusionHeight == 0 {
		return nil, fmt.Errorf("stake slash settlement v2 builder: verified proof, retained state and UTXO set required")
	}
	if err := retained.ValidateRetainedCollateral(proof.inclusionParent, proof.inclusionHeight-1,
		proof.proof.First.ValidatorPub, proof.proof.First.Height); err != nil {
		return nil, err
	}
	exposure, err := retained.OffenseRetainedNAPR(proof.proof.First.Height)
	if err != nil {
		return nil, err
	}
	totalBurn := ValidatorDoubleBlockBasePenaltyNAPR(exposure)
	plannedExposure, cuts, err := retained.PlanPenaltyAtOffense(proof.proof.First.Height, totalBurn)
	if err != nil || plannedExposure != exposure {
		return nil, fmt.Errorf("stake slash settlement v2 builder: invalid offense-era penalty plan")
	}
	lots := retained.CollateralLots()
	lotByKey := make(map[UTXOKey]StakeCollateralLot, len(lots))
	for _, lot := range lots {
		lotByKey[UTXOKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex}] = lot
	}
	batchCount := uint32((len(cuts) + MaxSlashSettlementBatchLots - 1) / MaxSlashSettlementBatchLots) // #nosec G115 -- bounded by collateral lot count
	txs := make([]Transaction, 0, batchCount)
	for batchIdx := uint32(0); batchIdx < batchCount; batchIdx++ {
		start := int(batchIdx) * MaxSlashSettlementBatchLots
		end := start + MaxSlashSettlementBatchLots
		if end > len(cuts) {
			end = len(cuts)
		}
		batchCuts := cuts[start:end]
		sourceLots := make([]UTXOKey, len(batchCuts))
		outputs := make([]Output, 0, len(batchCuts))
		rangeProofs := make([]*crypto.RangeProof, 0, len(batchCuts))
		var batchBurn, batchRemaining uint64
		for i, cut := range batchCuts {
			key := cut.Source
			lot, ok := lotByKey[key]
			if !ok || lot.MigrationVersion != 2 ||
				lot.RecoveryOneTimePub == (crypto.Point32{}) ||
				!utxos.IsStaked(key.TxHash, key.OutputIndex) {
				return nil, fmt.Errorf("stake slash settlement v2 builder: source lot %x:%d is not owner-recoverable retained collateral",
					key.TxHash[:8], key.OutputIndex)
			}
			sourceLots[i] = key
			batchBurn += cut.BurnNAPR
			batchRemaining += cut.RemainingNAPR
			if cut.RemainingNAPR == 0 {
				continue
			}
			outPub, err := StakeCollateralSlashOutputPublicV2(
				lot.RecoveryOneTimePub, proof.eventID, key.TxHash, key.OutputIndex,
			)
			if err != nil {
				return nil, err
			}
			txPub, err := StakeCollateralSlashOutputTxPubKeyV1(
				proof.genesis, proof.eventID, key.TxHash, key.OutputIndex,
			)
			if err != nil {
				return nil, err
			}
			blind, err := StakeCollateralSlashOutputBlindV1(
				proof.genesis, proof.eventID, key.TxHash, key.OutputIndex,
			)
			if err != nil {
				return nil, err
			}
			binding, commit, err := crypto.CreateAmountBinding(cut.RemainingNAPR, blind, outPub)
			if err != nil {
				return nil, fmt.Errorf("stake slash settlement v2 builder: amount binding: %w", err)
			}
			rangeProof, err := crypto.ProveRange(cut.RemainingNAPR, blind)
			if err != nil {
				return nil, fmt.Errorf("stake slash settlement v2 builder: range proof: %w", err)
			}
			outputs = append(outputs, Output{
				OneTimePub: outPub, TxPubKey: txPub, AmountCommit: commit, AmountBinding: binding,
			})
			rangeProofs = append(rangeProofs, rangeProof)
		}
		payload := StakeSlashSettlementPayloadV2{
			Stage:              StakeSlashPenaltyStageBase,
			Genesis:            proof.genesis,
			EventID:            proof.eventID,
			OffenseHeight:      proof.proof.First.Height,
			ValidatorPub:       append(crypto.ValidatorPubKey(nil), proof.proof.First.ValidatorPub...),
			SlashProof:         proof.Evidence(),
			BatchIndex:         batchIdx,
			BatchCount:         batchCount,
			ExposureNAPR:       exposure,
			TotalBurnNAPR:      totalBurn,
			BatchBurnNAPR:      batchBurn,
			BatchRemainingNAPR: batchRemaining,
			SourceLots:         sourceLots,
		}
		extra, err := EncodeStakeSlashSettlementExtraV2(payload)
		if err != nil {
			return nil, err
		}
		txs = append(txs, Transaction{
			Version: TxVersionStakeSlashSettlementV2, Outputs: outputs,
			RangeProofs: rangeProofs, Extra: extra,
		})
	}
	return txs, nil
}

// BuildStakeSlashCorrelationSettlementTxsV2 builds the deterministic
// correlation-penalty batches for a completed base slash event.
func (r *ValidatorRegistry) BuildStakeSlashCorrelationSettlementTxsV2(
	eventID crypto.Hash32,
	height uint64,
) ([]Transaction, error) {
	if r == nil || eventID == (crypto.Hash32{}) {
		return nil, fmt.Errorf("stake slash correlation v2 builder: registry and event ID required")
	}
	r.mu.RLock()
	record := cloneSlashedEventRecord(r.slashedEvents[eventID])
	if record == nil {
		r.mu.RUnlock()
		return nil, fmt.Errorf("stake slash correlation v2 builder: slash event not found")
	}
	entry := r.validators[record.ValidatorPub.Hex()]
	if entry == nil {
		r.mu.RUnlock()
		return nil, fmt.Errorf("stake slash correlation v2 builder: validator entry missing")
	}
	if entry.Status != ValidatorExited || entry.PenaltyCollateralUnlockHeight == 0 {
		r.mu.RUnlock()
		return nil, fmt.Errorf("stake slash correlation v2 builder: forced-exit hold is missing")
	}
	start, end, totalSlashed, totalActive, penalty, err := r.slashCorrelationSnapshotLocked(record, height)
	genesis := r.validatorPenaltyV2Genesis
	r.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	if record.CorrelationComplete || !record.BaseSettlementComplete {
		return nil, fmt.Errorf("stake slash correlation v2 builder: event is not awaiting correlation settlement")
	}
	lots := append([]StakeCollateralLot(nil), record.ReplacementLots...)
	if len(lots) == 0 {
		return nil, fmt.Errorf("stake slash correlation v2 builder: no retained offense-era collateral remains")
	}
	exposure, cuts, err := planStakeCollateralPenaltyLots(lots, penalty)
	if err != nil {
		return nil, err
	}
	if penalty == 0 {
		_, cuts, err = planStakeCollateralPenaltyLots(lots[:1], 0)
		if err != nil {
			return nil, err
		}
	} else if exposure != record.ExposureNAPR-record.TotalBurnNAPR {
		return nil, fmt.Errorf("stake slash correlation v2 builder: offense collateral remainder mismatch")
	}
	batchCount, err := settlementBatchCount(len(cuts))
	if err != nil {
		return nil, fmt.Errorf("stake slash correlation v2 builder: %w", err)
	}
	txs := make([]Transaction, 0, batchCount)
	for batchIndex := uint32(0); batchIndex < batchCount; batchIndex++ {
		startIndex := int(batchIndex) * MaxSlashSettlementBatchLots
		endIndex := startIndex + MaxSlashSettlementBatchLots
		if endIndex > len(cuts) {
			endIndex = len(cuts)
		}
		batchCuts := cuts[startIndex:endIndex]
		payload := StakeSlashSettlementPayloadV2{
			Stage: StakeSlashPenaltyStageCorrelation, Genesis: record.Genesis,
			EventID: record.EventID, OffenseHeight: record.OffenseHeight,
			ValidatorPub: append(crypto.ValidatorPubKey(nil), record.ValidatorPub...),
			SlashProof:   record.SlashProof, BatchIndex: batchIndex, BatchCount: batchCount,
			ExposureNAPR: record.ExposureNAPR, TotalBurnNAPR: penalty,
			BatchBurnNAPR: 0, CorrelationWindowStartHeight: start,
			CorrelationWindowEndHeight: end, TotalSlashedNAPR: totalSlashed,
			TotalActiveNAPR: totalActive, CorrelationPenaltyNAPR: penalty,
		}
		if payload.Genesis != genesis || genesis == (crypto.Hash32{}) {
			return nil, fmt.Errorf("stake slash correlation v2 builder: event chain binding mismatch")
		}
		outputs := make([]Output, 0, len(batchCuts))
		rangeProofs := make([]*crypto.RangeProof, 0, len(batchCuts))
		for _, cut := range batchCuts {
			key := UTXOKey{TxHash: cut.lot.TxHash, OutputIndex: cut.lot.OutputIndex}
			payload.SourceLots = append(payload.SourceLots, key)
			payload.BatchBurnNAPR += cut.burn
			payload.BatchRemainingNAPR += cut.remaining
			if cut.remaining == 0 {
				continue
			}
			outPub, err := StakeCollateralSlashOutputPublicV2(
				cut.lot.RecoveryOneTimePub, eventID, key.TxHash, key.OutputIndex,
			)
			if err != nil {
				return nil, err
			}
			txPub, err := StakeCollateralSlashOutputTxPubKeyV1(payload.Genesis, eventID, key.TxHash, key.OutputIndex)
			if err != nil {
				return nil, err
			}
			blind, err := StakeCollateralSlashOutputBlindV1(payload.Genesis, eventID, key.TxHash, key.OutputIndex)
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
				OneTimePub: outPub, TxPubKey: txPub, AmountCommit: commitment, AmountBinding: binding,
			})
			rangeProofs = append(rangeProofs, rangeProof)
		}
		extra, err := EncodeStakeSlashSettlementExtraV2(payload)
		if err != nil {
			return nil, err
		}
		txs = append(txs, Transaction{
			Version: TxVersionStakeSlashSettlementV2, Outputs: outputs,
			RangeProofs: rangeProofs, Extra: extra,
		})
	}
	return txs, nil
}

func (r *ValidatorRegistry) slashCorrelationSnapshotLocked(
	record *SlashedEventRecord,
	height uint64,
) (uint64, uint64, uint64, uint64, uint64, error) {
	if record == nil || !record.BaseSettlementComplete || record.CorrelationComplete {
		return 0, 0, 0, 0, 0, fmt.Errorf("stake slash correlation v2: completed base settlement required")
	}
	delay := ValidatorSlashingCorrelationDelayEpochs * EpochLength
	end, carry := bits.Add64(record.InclusionHeight, delay, 0)
	if carry != 0 || record.InclusionHeight > math.MaxUint64-delay ||
		height < end || height%EpochLength != 0 {
		return 0, 0, 0, 0, 0, fmt.Errorf("stake slash correlation v2: canonical epoch boundary after delay required")
	}
	start := record.InclusionHeight
	var totalSlashed uint64
	includedSelf := false
	for id, candidate := range r.slashedEvents {
		if candidate == nil || !candidate.BaseSettlementComplete ||
			candidate.InclusionHeight < start || candidate.InclusionHeight > end {
			continue
		}
		totalSlashed, carry = bits.Add64(totalSlashed, candidate.ExposureNAPR, 0)
		if carry != 0 {
			return 0, 0, 0, 0, 0, fmt.Errorf("stake slash correlation v2: slashed collateral total overflows")
		}
		if id == record.EventID {
			includedSelf = true
		}
	}
	if !includedSelf {
		return 0, 0, 0, 0, 0, fmt.Errorf("stake slash correlation v2: offense is outside its canonical cohort")
	}
	var totalActive uint64
	for _, entry := range r.validators {
		if entry == nil || entry.Status != ValidatorActive {
			continue
		}
		totalActive, carry = bits.Add64(totalActive, entry.StakeNAPR, 0)
		if carry != 0 {
			return 0, 0, 0, 0, 0, fmt.Errorf("stake slash correlation v2: active collateral total overflows")
		}
	}
	if totalActive == 0 {
		return 0, 0, 0, 0, 0, fmt.Errorf("stake slash correlation v2: active collateral snapshot is empty")
	}
	base := record.SettledBurnNAPR
	correlated := ValidatorCorrelationPenaltyNAPR(record.ExposureNAPR, totalSlashed, totalActive)
	total := ValidatorTotalSlashBurnNAPR(record.ExposureNAPR, base, correlated)
	return start, end, totalSlashed, totalActive, total - base, nil
}

func validateStakeSlashSettlementPayloadV2AgainstProof(
	payload StakeSlashSettlementPayloadV2,
	verified VerifiedSlashBlockProof,
) error {
	if !verified.FullBodiesVerified() {
		return fmt.Errorf("stake slash settlement v2: full candidate bodies were not authenticated by historical replay")
	}
	if payload.Stage != StakeSlashPenaltyStageBase ||
		payload.EventID != verified.EventID() ||
		payload.Genesis != verified.genesis ||
		payload.OffenseHeight != verified.proof.First.Height ||
		!bytes.Equal(payload.ValidatorPub, verified.proof.First.ValidatorPub) {
		return fmt.Errorf("stake slash settlement v2: payload does not match verified base offense")
	}
	return nil
}

func slashSettlementV2ProofHash(proof SlashBlockProof) (crypto.Hash32, error) {
	raw, err := proof.MarshalBinary()
	if err != nil {
		return crypto.Hash32{}, err
	}
	return crypto.HashBytes([]byte("aperod/stake-slash-proof/v2"), raw), nil
}

func (r *ValidatorRegistry) validateStakeSlashSettlementV2(
	tx Transaction,
	height uint64,
	entry *ValidatorEntry,
	existing *SlashedEventRecord,
	genesis crypto.Hash32,
	activation uint64,
	utxos *UTXOSet,
	verifier func(proof SlashBlockProof, inclusionHeight uint64) (VerifiedSlashBlockProof, error),
) (StakeSlashSettlementPayloadV2, []stakeCollateralLotSlashCut, error) {
	payload, err := decodeStakeSlashSettlementTransactionV2(tx)
	if err != nil {
		return StakeSlashSettlementPayloadV2{}, nil, err
	}
	fail := func(reason string) (StakeSlashSettlementPayloadV2, []stakeCollateralLotSlashCut, error) {
		return StakeSlashSettlementPayloadV2{}, nil, fmt.Errorf("stake slash settlement v2: %s", reason)
	}
	if payload.Stage == StakeSlashPenaltyStageCorrelation {
		return r.validateStakeSlashCorrelationSettlementV2(
			tx, height, entry, existing, genesis, activation, utxos, payload,
		)
	}
	if payload.Stage != StakeSlashPenaltyStageBase {
		return fail("unknown penalty stage")
	}
	if activation == 0 || height < activation || payload.Genesis != genesis {
		return fail("not configured, pre-activation, or cross-chain")
	}
	if entry == nil || entry.Seeded || !entry.StakeDepositIndexComplete ||
		len(entry.CollateralLots) == 0 || !bytes.Equal(entry.PubKey, payload.ValidatorPub) {
		return fail("complete real collateral and matching validator required")
	}
	if payload.BatchCount == 0 || payload.BatchIndex >= payload.BatchCount {
		return fail("invalid batch index or count")
	}
	proofHash, err := slashSettlementV2ProofHash(payload.SlashProof)
	if err != nil {
		return StakeSlashSettlementPayloadV2{}, nil, err
	}

	var originalLots []StakeCollateralLot
	if existing == nil {
		if payload.BatchIndex != 0 || verifier == nil || utxos == nil {
			return fail("first base batch requires proof verifier and UTXO set")
		}
		verified, err := verifier(payload.SlashProof, height)
		if err != nil {
			return StakeSlashSettlementPayloadV2{}, nil,
				fmt.Errorf("stake slash settlement v2: proof rejected: %w", err)
		}
		if err := validateStakeSlashSettlementPayloadV2AgainstProof(payload, verified); err != nil {
			return StakeSlashSettlementPayloadV2{}, nil, err
		}
		retained, err := NewRetainedSlashCollateralState(
			verified.genesis, verified.inclusionParent, height-1, entry, utxos.TakeSnapshotView(),
		)
		if err != nil {
			return StakeSlashSettlementPayloadV2{}, nil, err
		}
		if err := retained.ValidateRetainedCollateral(
			verified.inclusionParent, height-1, payload.ValidatorPub, payload.OffenseHeight,
		); err != nil {
			return StakeSlashSettlementPayloadV2{}, nil, err
		}
		originalLots = retained.CollateralLots()
		if payload.EventID != verified.EventID() ||
			verified.InclusionParentHash() != verified.inclusionParent ||
			verified.InclusionHeight() != height {
			return fail("verified offense is not bound to this inclusion block")
		}
	} else {
		if existing.Completed || existing.BaseSettlementComplete ||
			existing.EventID != payload.EventID ||
			existing.ProofHash != proofHash ||
			!bytes.Equal(existing.ValidatorPub, payload.ValidatorPub) ||
			existing.OffenseHeight != payload.OffenseHeight ||
			existing.CompletedBatches != payload.BatchIndex ||
			existing.TotalBatches != payload.BatchCount {
			return fail("inconsistent or already completed base settlement")
		}
		originalLots = append([]StakeCollateralLot(nil), existing.OriginalLots...)
		if len(originalLots) == 0 {
			return fail("base settlement replay fence lacks its original collateral view")
		}
	}

	eligible := make([]StakeCollateralLot, 0, len(originalLots))
	for _, lot := range originalLots {
		if lot.DepositHeight <= payload.OffenseHeight {
			eligible = append(eligible, lot)
		}
	}
	exposure, err := sumStakeCollateralLots(eligible)
	if err != nil || exposure == 0 {
		return fail("offense-era collateral exposure is unavailable")
	}
	totalBurn := ValidatorDoubleBlockBasePenaltyNAPR(exposure)
	plannedExposure, cuts, err := planStakeCollateralPenaltyLots(eligible, totalBurn)
	if err != nil || plannedExposure != exposure {
		return fail("invalid deterministic base penalty plan")
	}
	expectedBatches := uint32((len(cuts) + MaxSlashSettlementBatchLots - 1) /
		MaxSlashSettlementBatchLots) // #nosec G115 -- bounded by registry lot count
	if payload.ExposureNAPR != exposure || payload.TotalBurnNAPR != totalBurn ||
		payload.BatchCount != expectedBatches {
		return fail("exposure, base penalty, or batch count mismatch")
	}
	start := int(payload.BatchIndex) * MaxSlashSettlementBatchLots
	end := start + MaxSlashSettlementBatchLots
	if end > len(cuts) {
		end = len(cuts)
	}
	batchCuts := cuts[start:end]
	if len(payload.SourceLots) != len(batchCuts) {
		return fail("source lot count mismatch")
	}
	var batchBurn, batchRemaining uint64
	for i, cut := range batchCuts {
		key := UTXOKey{TxHash: cut.lot.TxHash, OutputIndex: cut.lot.OutputIndex}
		if payload.SourceLots[i] != key {
			return fail("source outpoint order mismatch")
		}
		if cut.lot.MigrationVersion != 2 ||
			cut.lot.RecoveryOneTimePub == (crypto.Point32{}) {
			return fail("source lot lacks owner-authorized V2 recovery")
		}
		if utxos != nil && !utxos.IsStaked(key.TxHash, key.OutputIndex) {
			return fail("source lot is not retained in the staked set")
		}
		var carry uint64
		batchBurn, carry = bits.Add64(batchBurn, cut.burn, 0)
		if carry != 0 {
			return fail("batch burn overflows")
		}
		batchRemaining, carry = bits.Add64(batchRemaining, cut.remaining, 0)
		if carry != 0 {
			return fail("batch remainder overflows")
		}
	}
	if payload.BatchBurnNAPR != batchBurn || payload.BatchRemainingNAPR != batchRemaining {
		return fail("batch totals mismatch")
	}
	if err := validateStakeSlashSettlementOutputs(payload.legacyFields(), tx, batchCuts); err != nil {
		return StakeSlashSettlementPayloadV2{}, nil, err
	}
	return payload, batchCuts, nil
}

func (r *ValidatorRegistry) validateStakeSlashCorrelationSettlementV2(
	tx Transaction,
	height uint64,
	entry *ValidatorEntry,
	existing *SlashedEventRecord,
	genesis crypto.Hash32,
	activation uint64,
	utxos *UTXOSet,
	payload StakeSlashSettlementPayloadV2,
) (StakeSlashSettlementPayloadV2, []stakeCollateralLotSlashCut, error) {
	fail := func(reason string) (StakeSlashSettlementPayloadV2, []stakeCollateralLotSlashCut, error) {
		return StakeSlashSettlementPayloadV2{}, nil,
			fmt.Errorf("stake slash correlation v2: %s", reason)
	}
	if activation == 0 || height < activation || genesis == (crypto.Hash32{}) ||
		payload.Genesis != genesis || entry == nil || existing == nil || utxos == nil ||
		!existing.BaseSettlementComplete || existing.CorrelationComplete || existing.Completed ||
		existing.EventID != payload.EventID || existing.Genesis != payload.Genesis ||
		existing.OffenseHeight != payload.OffenseHeight ||
		!bytes.Equal(existing.ValidatorPub, payload.ValidatorPub) ||
		entry.Status != ValidatorExited || entry.PenaltyCollateralUnlockHeight == 0 {
		return fail("event, chain, base settlement, or forced-exit hold is invalid")
	}
	proofHash, err := slashSettlementV2ProofHash(payload.SlashProof)
	if err != nil || proofHash != existing.ProofHash {
		return fail("correlation proof does not match the fenced base offense")
	}
	if payload.SlashProof.First.Height != existing.OffenseHeight ||
		!bytes.Equal(payload.SlashProof.First.ValidatorPub, existing.ValidatorPub) {
		return fail("correlation proof identity differs from the base offense")
	}

	var windowStart, windowEnd, totalSlashed, totalActive, penalty uint64
	if existing.CorrelationTotalBatches == 0 {
		windowStart, windowEnd, totalSlashed, totalActive, penalty, err =
			r.slashCorrelationSnapshotLocked(existing, height)
		if err != nil {
			return StakeSlashSettlementPayloadV2{}, nil, err
		}
	} else {
		windowStart = existing.CorrelationWindowStartHeight
		windowEnd = existing.CorrelationWindowEndHeight
		totalSlashed = existing.TotalSlashedNAPR
		totalActive = existing.TotalActiveNAPR
		penalty = existing.CorrelationPenaltyNAPR
		if height < windowEnd || height%EpochLength != 0 {
			return fail("correlation batches are not at the fixed epoch boundary")
		}
	}
	if payload.CorrelationWindowStartHeight != windowStart ||
		payload.CorrelationWindowEndHeight != windowEnd ||
		payload.TotalSlashedNAPR != totalSlashed || payload.TotalActiveNAPR != totalActive ||
		payload.CorrelationPenaltyNAPR != penalty || payload.TotalBurnNAPR != penalty ||
		payload.ExposureNAPR != existing.ExposureNAPR {
		return fail("correlation snapshot or deterministic penalty mismatch")
	}
	if existing.CorrelationTotalBatches != 0 {
		if existing.CorrelationTotalBatches != payload.BatchCount ||
			existing.CorrelationCompletedBatches != payload.BatchIndex ||
			existing.CorrelationSettledBurnNAPR > penalty {
			return fail("correlation batch replay fence mismatch")
		}
	} else if payload.BatchIndex != 0 {
		return fail("first correlation batch must start at zero")
	}

	sourceLots := existing.CorrelationSourceLots
	if len(sourceLots) == 0 {
		sourceLots = existing.ReplacementLots
	}
	if len(sourceLots) == 0 {
		return fail("no retained offense-era collateral remains")
	}
	totalOffenseRemainder, err := sumStakeCollateralLots(existing.ReplacementLots)
	if err != nil || existing.SettledBurnNAPR > existing.ExposureNAPR ||
		totalOffenseRemainder != existing.ExposureNAPR-existing.SettledBurnNAPR {
		return fail("retained offense-era collateral does not match the base settlement")
	}
	if penalty == 0 && existing.CorrelationTotalBatches == 0 {
		sourceLots = sourceLots[:1]
	}
	available, err := sumStakeCollateralLots(sourceLots)
	if err != nil || penalty > available {
		return fail("correlation penalty exceeds the selected retained collateral")
	}
	plannedExposure, cuts, err := planStakeCollateralPenaltyLots(sourceLots, penalty)
	if err != nil || plannedExposure != available {
		return fail("invalid correlation allocation")
	}
	if penalty == 0 {
		_, cuts, err = planStakeCollateralPenaltyLots(sourceLots[:1], 0)
		if err != nil {
			return StakeSlashSettlementPayloadV2{}, nil, err
		}
	}
	batchCount, err := settlementBatchCount(len(cuts))
	if err != nil {
		return fail("correlation batch count exceeds the wire range")
	}
	if batchCount == 0 || payload.BatchCount != batchCount {
		return fail("correlation batch count mismatch")
	}
	start := int(payload.BatchIndex) * MaxSlashSettlementBatchLots
	end := start + MaxSlashSettlementBatchLots
	if end > len(cuts) {
		end = len(cuts)
	}
	batchCuts := cuts[start:end]
	if len(payload.SourceLots) != len(batchCuts) {
		return fail("correlation source lot count mismatch")
	}
	var batchBurn, batchRemaining uint64
	for i, cut := range batchCuts {
		key := UTXOKey{TxHash: cut.lot.TxHash, OutputIndex: cut.lot.OutputIndex}
		if payload.SourceLots[i] != key || cut.lot.MigrationVersion != 2 ||
			cut.lot.RecoveryOneTimePub == (crypto.Point32{}) ||
			!utxos.IsStaked(key.TxHash, key.OutputIndex) {
			return fail("correlation source is not the expected owner-recoverable staked lot")
		}
		batchBurn, err = checkedPenaltyAdd(batchBurn, cut.burn)
		if err != nil {
			return fail("correlation batch burn overflows")
		}
		batchRemaining, err = checkedPenaltyAdd(batchRemaining, cut.remaining)
		if err != nil {
			return fail("correlation batch remainder overflows")
		}
	}
	if payload.BatchBurnNAPR != batchBurn || payload.BatchRemainingNAPR != batchRemaining {
		return fail("correlation batch totals mismatch")
	}
	if err := validateStakeSlashSettlementOutputs(payload.legacyFields(), tx, batchCuts); err != nil {
		return StakeSlashSettlementPayloadV2{}, nil, err
	}
	return payload, batchCuts, nil
}

func sumStakeCollateralLots(lots []StakeCollateralLot) (uint64, error) {
	var total uint64
	for _, lot := range lots {
		next, carry := bits.Add64(total, lot.Amount, 0)
		if carry != 0 {
			return 0, fmt.Errorf("stake collateral sum overflows uint64")
		}
		total = next
	}
	return total, nil
}

func slashSettlementV2ReplacementLots(
	tx Transaction,
	height uint64,
	payload StakeSlashSettlementPayloadV2,
	cuts []stakeCollateralLotSlashCut,
	lots []StakeCollateralLot,
) ([]StakeCollateralLot, []UTXOKey, error) {
	byKey := make(map[UTXOKey]StakeCollateralLot, len(lots))
	for _, lot := range lots {
		byKey[UTXOKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex}] = lot
	}
	txHash := tx.Hash()
	var replacements []StakeCollateralLot
	var replacementKeys []UTXOKey
	outputIndex := uint32(0)
	for _, cut := range cuts {
		if cut.remaining == 0 {
			continue
		}
		key := UTXOKey{TxHash: cut.lot.TxHash, OutputIndex: cut.lot.OutputIndex}
		lot, ok := byKey[key]
		if !ok {
			return nil, nil, fmt.Errorf("stake slash settlement v2: source lot disappeared")
		}
		blind, err := StakeCollateralSlashOutputBlindV1(
			payload.Genesis, payload.EventID, key.TxHash, key.OutputIndex,
		)
		if err != nil {
			return nil, nil, err
		}
		recoveryPub, err := StakeCollateralSlashOutputPublicV2(
			lot.RecoveryOneTimePub, payload.EventID, key.TxHash, key.OutputIndex,
		)
		if err != nil {
			return nil, nil, err
		}
		replacements = append(replacements, StakeCollateralLot{
			TxHash: txHash, OutputIndex: outputIndex, Amount: cut.remaining,
			Blind: blind, DepositHeight: lot.DepositHeight, MigrationVersion: 2,
			RecoveryOneTimePub: recoveryPub, MigrationHeight: height,
		})
		replacementKeys = append(replacementKeys, UTXOKey{TxHash: txHash, OutputIndex: outputIndex})
		outputIndex++
	}
	if int(outputIndex) != len(tx.Outputs) {
		return nil, nil, fmt.Errorf("stake slash settlement v2: replacement output count mismatch")
	}
	return replacements, replacementKeys, nil
}

func finalizeSlashSettlementV2(
	entry *ValidatorEntry,
	record *SlashedEventRecord,
	height uint64,
) error {
	if entry == nil || record == nil ||
		record.CompletedBatches != record.TotalBatches ||
		record.SettledBurnNAPR != record.TotalBurnNAPR {
		return fmt.Errorf("stake slash settlement v2: incomplete base settlement")
	}
	settled := make(map[UTXOKey]struct{}, len(record.SettledLots))
	for _, key := range record.SettledLots {
		if _, duplicate := settled[key]; duplicate {
			return fmt.Errorf("stake slash settlement v2: source outpoint settled twice")
		}
		settled[key] = struct{}{}
	}
	remaining := make([]StakeCollateralLot, 0, len(entry.CollateralLots))
	for _, lot := range entry.CollateralLots {
		key := UTXOKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex}
		if _, consumed := settled[key]; !consumed {
			remaining = append(remaining, lot)
		}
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
	_, after, err := planValidatorPenaltyClaims(entry, record.TotalBurnNAPR)
	if err != nil {
		return err
	}
	delay := ValidatorSlashingWithdrawalDelayEpochs * EpochLength
	unlock, carry := bits.Add64(height, delay, 0)
	if carry != 0 || height > math.MaxUint64-delay {
		return fmt.Errorf("stake slash settlement v2: collateral unlock height overflows")
	}
	entry.CollateralLots = remaining
	entry.StakeNAPR = after.StakeNAPR
	entry.UnbondingQueue = after.UnbondingQueue
	entry.MaturedUnbondingQueue = after.MaturedUnbondingQueue
	entry.Status = ValidatorExited
	entry.UnbondEndBlock = 0
	entry.PenaltyCollateralUnlockHeight = unlock
	record.BaseSettlementComplete = true
	return nil
}

func finalizeSlashCorrelationV2(entry *ValidatorEntry, record *SlashedEventRecord) error {
	if entry == nil || record == nil || !record.BaseSettlementComplete ||
		record.CorrelationTotalBatches == 0 ||
		record.CorrelationCompletedBatches != record.CorrelationTotalBatches ||
		record.CorrelationSettledBurnNAPR != record.CorrelationPenaltyNAPR {
		return fmt.Errorf("stake slash correlation v2: incomplete settlement")
	}
	settled := make(map[UTXOKey]struct{}, len(record.CorrelationSettledLots))
	for _, key := range record.CorrelationSettledLots {
		if _, duplicate := settled[key]; duplicate {
			return fmt.Errorf("stake slash correlation v2: source outpoint settled twice")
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
		return fmt.Errorf("stake slash correlation v2: source lots differ from validator collateral")
	}
	remaining = append(remaining, record.CorrelationReplacementLots...)
	sort.Slice(remaining, func(i, j int) bool {
		if remaining[i].DepositHeight != remaining[j].DepositHeight {
			return remaining[i].DepositHeight < remaining[j].DepositHeight
		}
		if c := bytes.Compare(remaining[i].TxHash[:], remaining[j].TxHash[:]); c != 0 {
			return c < 0
		}
		return remaining[i].OutputIndex < remaining[j].OutputIndex
	})
	claimsExposure, after, err := planValidatorPenaltyClaims(entry, record.CorrelationPenaltyNAPR)
	if err != nil || record.CorrelationPenaltyNAPR > claimsExposure {
		return fmt.Errorf("stake slash correlation v2: claim debit exceeds retained accounting")
	}
	totalBurn, err := checkedPenaltyAdd(record.SettledBurnNAPR, record.CorrelationPenaltyNAPR)
	if err != nil || totalBurn > record.ExposureNAPR {
		return fmt.Errorf("stake slash correlation v2: total offense burn exceeds collateral")
	}
	available, err := sumStakeCollateralLots(record.CorrelationSourceLots)
	if err != nil || available < record.CorrelationPenaltyNAPR {
		return fmt.Errorf("stake slash correlation v2: retained offense collateral is insufficient")
	}
	remainder, err := sumStakeCollateralLots(record.CorrelationReplacementLots)
	if err != nil || remainder != available-record.CorrelationPenaltyNAPR {
		return fmt.Errorf("stake slash correlation v2: replacement collateral does not match the burn")
	}
	entry.CollateralLots = remaining
	entry.StakeNAPR = after.StakeNAPR
	entry.UnbondingQueue = after.UnbondingQueue
	entry.MaturedUnbondingQueue = after.MaturedUnbondingQueue
	record.TotalBurnNAPR = totalBurn
	record.SettledBurnNAPR = totalBurn
	record.CorrelationComplete = true
	record.Completed = true
	return nil
}

func (r *ValidatorRegistry) applyStakeSlashSettlementV2Locked(
	tx Transaction,
	height uint64,
	isReplay bool,
) ([]*UTXO, []UTXOKey, error) {
	payload, err := decodeStakeSlashSettlementTransactionV2(tx)
	if err != nil {
		return nil, nil, err
	}
	if r.slashedEvents == nil {
		r.slashedEvents = make(map[crypto.Hash32]*SlashedEventRecord)
	}
	key := payload.ValidatorPub.Hex()
	entry := r.validators[key]
	existing := r.slashedEvents[payload.EventID]
	payload, cuts, err := r.validateStakeSlashSettlementV2(
		tx, height, entry, existing, r.validatorPenaltyV2Genesis,
		r.stakeSlashSettlementV2Activation, r.utxos, r.slashProofVerifier,
	)
	if err != nil {
		return nil, nil, err
	}
	if r.utxos == nil {
		return nil, nil, fmt.Errorf("stake slash settlement v2: UTXO set unavailable")
	}
	if payload.Stage == StakeSlashPenaltyStageCorrelation {
		return r.applyStakeSlashCorrelationSettlementV2Locked(
			tx, height, payload, cuts, entry, existing,
		)
	}
	originalLots := entry.CollateralLots
	if existing != nil {
		originalLots = existing.OriginalLots
	}
	replacements, replacementKeys, err := slashSettlementV2ReplacementLots(
		tx, height, payload, cuts, originalLots,
	)
	if err != nil {
		return nil, nil, err
	}
	sourceKeys := append([]UTXOKey(nil), payload.SourceLots...)
	images := make([]crypto.KeyImage, 0, len(cuts))
	seenImages := make(map[crypto.KeyImage]struct{}, len(cuts))
	for _, cut := range cuts {
		source := UTXOKey{TxHash: cut.lot.TxHash, OutputIndex: cut.lot.OutputIndex}
		lot := findStakeLot(originalLots, source)
		if lot == nil {
			return nil, nil, fmt.Errorf("stake slash settlement v2: source lot not found")
		}
		if lot.OwnerKeyImage == (crypto.KeyImage{}) {
			continue
		}
		if _, duplicate := seenImages[lot.OwnerKeyImage]; duplicate {
			return nil, nil, fmt.Errorf("stake slash settlement v2: duplicate owner key image")
		}
		seenImages[lot.OwnerKeyImage] = struct{}{}
		images = append(images, lot.OwnerKeyImage)
	}

	nextRecord := cloneSlashedEventRecord(existing)
	if nextRecord == nil {
		proofHash, err := slashSettlementV2ProofHash(payload.SlashProof)
		if err != nil {
			return nil, nil, err
		}
		nextRecord = &SlashedEventRecord{
			EventID: payload.EventID, Genesis: payload.Genesis,
			ValidatorPub:  append(crypto.ValidatorPubKey(nil), payload.ValidatorPub...),
			OffenseHeight: payload.OffenseHeight, InclusionHeight: height,
			ExposureNAPR: payload.ExposureNAPR, TotalBurnNAPR: payload.TotalBurnNAPR,
			TotalBatches: payload.BatchCount,
			OriginalLots: append([]StakeCollateralLot(nil), entry.CollateralLots...),
			ProofHash:    proofHash,
			SlashProof: SlashBlockProof{
				First:  copySlashHeader(payload.SlashProof.First),
				Second: copySlashHeader(payload.SlashProof.Second),
			},
		}
	}
	nextRecord.SettledBurnNAPR, err = checkedPenaltyAdd(
		nextRecord.SettledBurnNAPR, payload.BatchBurnNAPR,
	)
	if err != nil || nextRecord.CompletedBatches == math.MaxUint32 {
		return nil, nil, fmt.Errorf("stake slash settlement v2: batch progress overflow")
	}
	nextRecord.CompletedBatches++
	nextRecord.SettledLots = append(nextRecord.SettledLots, payload.SourceLots...)
	nextRecord.ReplacementLots = append(nextRecord.ReplacementLots, replacements...)

	nextEntry := cloneValidatorEntry(entry)
	if nextRecord.CompletedBatches == nextRecord.TotalBatches {
		if err := finalizeSlashSettlementV2(nextEntry, nextRecord, height); err != nil {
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
	consumed, err := r.utxos.ReplaceStakedCollateralBatch(sourceKeys, replacementKeys)
	if err != nil {
		undoNewImages()
		return nil, nil, fmt.Errorf("stake slash settlement v2: atomic source replacement: %w", err)
	}
	if len(consumed) != len(sourceKeys) {
		undoNewImages()
		for _, u := range consumed {
			r.utxos.RestoreStakedFromSlash(u)
		}
		for _, k := range replacementKeys {
			r.utxos.UnmarkStaked(k.TxHash, k.OutputIndex)
		}
		return nil, nil, fmt.Errorf("stake slash settlement v2: incomplete atomic source replacement")
	}
	r.slashedEvents[payload.EventID] = nextRecord
	if nextRecord.BaseSettlementComplete {
		r.validators[key] = nextEntry
	}
	_ = isReplay // both live application and replay require the same proof fence
	return consumed, replacementKeys, nil
}

func (r *ValidatorRegistry) applyStakeSlashCorrelationSettlementV2Locked(
	tx Transaction,
	height uint64,
	payload StakeSlashSettlementPayloadV2,
	cuts []stakeCollateralLotSlashCut,
	entry *ValidatorEntry,
	existing *SlashedEventRecord,
) ([]*UTXO, []UTXOKey, error) {
	if entry == nil || existing == nil {
		return nil, nil, fmt.Errorf("stake slash correlation v2: validator and event record required")
	}
	sourceLots := existing.CorrelationSourceLots
	if len(sourceLots) == 0 {
		sourceLots = existing.ReplacementLots
	}
	replacements, replacementKeys, err := slashSettlementV2ReplacementLots(
		tx, height, payload, cuts, sourceLots,
	)
	if err != nil {
		return nil, nil, err
	}
	nextRecord := cloneSlashedEventRecord(existing)
	if nextRecord.CorrelationTotalBatches == 0 {
		nextRecord.CorrelationWindowStartHeight = payload.CorrelationWindowStartHeight
		nextRecord.CorrelationWindowEndHeight = payload.CorrelationWindowEndHeight
		nextRecord.TotalSlashedNAPR = payload.TotalSlashedNAPR
		nextRecord.TotalActiveNAPR = payload.TotalActiveNAPR
		nextRecord.CorrelationPenaltyNAPR = payload.CorrelationPenaltyNAPR
		nextRecord.CorrelationTotalBatches = payload.BatchCount
		nextRecord.CorrelationSourceLots = append([]StakeCollateralLot(nil), sourceLots...)
	}
	nextRecord.CorrelationSettledBurnNAPR, err = checkedPenaltyAdd(
		nextRecord.CorrelationSettledBurnNAPR, payload.BatchBurnNAPR,
	)
	if err != nil || nextRecord.CorrelationCompletedBatches == math.MaxUint32 {
		return nil, nil, fmt.Errorf("stake slash correlation v2: batch progress overflow")
	}
	nextRecord.CorrelationCompletedBatches++
	nextRecord.CorrelationSettledLots = append(
		nextRecord.CorrelationSettledLots, payload.SourceLots...,
	)
	nextRecord.CorrelationReplacementLots = append(
		nextRecord.CorrelationReplacementLots, replacements...,
	)
	nextEntry := cloneValidatorEntry(entry)
	if nextRecord.CorrelationCompletedBatches == nextRecord.CorrelationTotalBatches {
		if err := finalizeSlashCorrelationV2(nextEntry, nextRecord); err != nil {
			return nil, nil, err
		}
	}

	consumed, err := r.utxos.ReplaceStakedCollateralBatch(payload.SourceLots, replacementKeys)
	if err != nil {
		return nil, nil, fmt.Errorf("stake slash correlation v2: atomic source replacement: %w", err)
	}
	if len(consumed) != len(payload.SourceLots) {
		for _, u := range consumed {
			r.utxos.RestoreStakedFromSlash(u)
		}
		for _, key := range replacementKeys {
			r.utxos.UnmarkStaked(key.TxHash, key.OutputIndex)
		}
		return nil, nil, fmt.Errorf("stake slash correlation v2: incomplete atomic source replacement")
	}
	r.slashedEvents[payload.EventID] = nextRecord
	if nextRecord.CorrelationComplete {
		r.validators[payload.ValidatorPub.Hex()] = nextEntry
	}
	return consumed, replacementKeys, nil
}

func findStakeLot(lots []StakeCollateralLot, key UTXOKey) *StakeCollateralLot {
	for i := range lots {
		if lots[i].TxHash == key.TxHash && lots[i].OutputIndex == key.OutputIndex {
			return &lots[i]
		}
	}
	return nil
}

func checkedPenaltyAdd(a, b uint64) (uint64, error) {
	result, carry := bits.Add64(a, b, 0)
	if carry != 0 {
		return 0, fmt.Errorf("penalty total overflow")
	}
	return result, nil
}

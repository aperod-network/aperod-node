package core

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/bits"

	"github.com/aperod/aperod/crypto"
)

const (
	// MaxSlashSettlementBatchLots caps the number of collateral lots settled per
	// canonical settlement transaction so every output fits within the standard
	// 16-output transaction limit while allowing arbitrarily many lots across
	// sequential batches.
	MaxSlashSettlementBatchLots = 16

	stakeSlashSettlementMagicV1   = "SSL1"
	stakeSlashSettlementVersionV1 = byte(1)
	// header: 4 magic + 1 version + 32 genesis + 32 eventID + 8 offenseHeight +
	// 32 validatorPub + SlashBlockProofSize + 4 batchIndex + 4 batchCount +
	// 8 exposure + 8 totalBurn + 8 batchBurn + 8 batchRemaining + 2 lotCount.
	stakeSlashSettlementHeaderSizeV1 = 4 + 1 + 32 + 32 + 8 + 32 + SlashBlockProofSize + 4 + 4 + 8 + 8 + 8 + 8 + 2
	stakeSlashSettlementLotSizeV1    = 32 + 4
)

func settlementBatchCount(cutCount int) (uint32, error) {
	if cutCount < 0 {
		return 0, fmt.Errorf("settlement batch count: negative cut count")
	}
	batches := cutCount / MaxSlashSettlementBatchLots
	if cutCount%MaxSlashSettlementBatchLots != 0 {
		batches++
	}
	if uint64(batches) > uint64(^uint32(0)) { // #nosec G115 -- cutCount is nonnegative and division preserves that bound.
		return 0, fmt.Errorf("settlement batch count exceeds the wire range")
	}
	return uint32(batches), nil // #nosec G115 -- batches was checked against MaxUint32 immediately above.
}

// StakeSlashSettlementPayloadV1 is the canonical wire payload for one batch of
// a 10% collateral slash settlement transaction.
type StakeSlashSettlementPayloadV1 struct {
	Genesis            crypto.Hash32
	EventID            crypto.Hash32
	OffenseHeight      uint64
	ValidatorPub       crypto.ValidatorPubKey
	SlashProof         SlashBlockProof
	BatchIndex         uint32
	BatchCount         uint32
	ExposureNAPR       uint64
	TotalBurnNAPR      uint64
	BatchBurnNAPR      uint64
	BatchRemainingNAPR uint64
	SourceLots         []UTXOKey
}

// SlashedEventRecord is the durable, snapshot-persisted replay fence and
// multi-batch progress record for one authenticated slash offense.
type SlashedEventRecord struct {
	EventID                      crypto.Hash32          `json:"event_id"`
	Genesis                      crypto.Hash32          `json:"genesis,omitempty"`
	ValidatorPub                 crypto.ValidatorPubKey `json:"validator_pub"`
	OffenseHeight                uint64                 `json:"offense_height"`
	InclusionHeight              uint64                 `json:"inclusion_height"`
	ExposureNAPR                 uint64                 `json:"exposure_napr"`
	TotalBurnNAPR                uint64                 `json:"total_burn_napr"`
	SettledBurnNAPR              uint64                 `json:"settled_burn_napr"`
	TotalBatches                 uint32                 `json:"total_batches"`
	CompletedBatches             uint32                 `json:"completed_batches"`
	Completed                    bool                   `json:"completed"`
	InactivityPenalty            bool                   `json:"inactivity_penalty,omitempty"`
	InactivityEpoch              uint64                 `json:"inactivity_epoch,omitempty"`
	InactivityScore              uint64                 `json:"inactivity_score,omitempty"`
	SettledLots                  []UTXOKey              `json:"settled_lots,omitempty"`
	BaseSettlementComplete       bool                   `json:"base_settlement_complete,omitempty"`
	OriginalLots                 []StakeCollateralLot   `json:"original_lots,omitempty"`
	ReplacementLots              []StakeCollateralLot   `json:"replacement_lots,omitempty"`
	ProofHash                    crypto.Hash32          `json:"proof_hash,omitempty"`
	SlashProof                   SlashBlockProof        `json:"slash_proof,omitempty"`
	CorrelationWindowStartHeight uint64                 `json:"correlation_window_start_height,omitempty"`
	CorrelationWindowEndHeight   uint64                 `json:"correlation_window_end_height,omitempty"`
	TotalSlashedNAPR             uint64                 `json:"total_slashed_napr,omitempty"`
	TotalActiveNAPR              uint64                 `json:"total_active_napr,omitempty"`
	CorrelationPenaltyNAPR       uint64                 `json:"correlation_penalty_napr,omitempty"`
	CorrelationSettledBurnNAPR   uint64                 `json:"correlation_settled_burn_napr,omitempty"`
	CorrelationTotalBatches      uint32                 `json:"correlation_total_batches,omitempty"`
	CorrelationCompletedBatches  uint32                 `json:"correlation_completed_batches,omitempty"`
	CorrelationSettledLots       []UTXOKey              `json:"correlation_settled_lots,omitempty"`
	CorrelationSourceLots        []StakeCollateralLot   `json:"correlation_source_lots,omitempty"`
	CorrelationReplacementLots   []StakeCollateralLot   `json:"correlation_replacement_lots,omitempty"`
	CorrelationComplete          bool                   `json:"correlation_complete,omitempty"`
}

func cloneSlashedEventRecord(rec *SlashedEventRecord) *SlashedEventRecord {
	if rec == nil {
		return nil
	}
	cp := *rec
	if rec.ValidatorPub != nil {
		cp.ValidatorPub = append(crypto.ValidatorPubKey(nil), rec.ValidatorPub...)
	}
	if rec.SettledLots != nil {
		cp.SettledLots = append([]UTXOKey(nil), rec.SettledLots...)
	}
	if rec.OriginalLots != nil {
		cp.OriginalLots = append([]StakeCollateralLot(nil), rec.OriginalLots...)
	}
	if rec.ReplacementLots != nil {
		cp.ReplacementLots = append([]StakeCollateralLot(nil), rec.ReplacementLots...)
	}
	cp.SlashProof = SlashBlockProof{
		First:  copySlashHeader(rec.SlashProof.First),
		Second: copySlashHeader(rec.SlashProof.Second),
	}
	if rec.CorrelationSettledLots != nil {
		cp.CorrelationSettledLots = append([]UTXOKey(nil), rec.CorrelationSettledLots...)
	}
	if rec.CorrelationSourceLots != nil {
		cp.CorrelationSourceLots = append([]StakeCollateralLot(nil), rec.CorrelationSourceLots...)
	}
	if rec.CorrelationReplacementLots != nil {
		cp.CorrelationReplacementLots = append([]StakeCollateralLot(nil), rec.CorrelationReplacementLots...)
	}
	return &cp
}

func deepCopySlashedEvents(src map[crypto.Hash32]*SlashedEventRecord) map[crypto.Hash32]*SlashedEventRecord {
	if len(src) == 0 {
		return make(map[crypto.Hash32]*SlashedEventRecord)
	}
	dst := make(map[crypto.Hash32]*SlashedEventRecord, len(src))
	for k, v := range src {
		dst[k] = cloneSlashedEventRecord(v)
	}
	return dst
}

func encodeSlashedEventsSnapshot(src map[crypto.Hash32]*SlashedEventRecord) map[string]*SlashedEventRecord {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]*SlashedEventRecord, len(src))
	for k, v := range src {
		out[hex.EncodeToString(k[:])] = cloneSlashedEventRecord(v)
	}
	return out
}

func decodeSlashedEventsSnapshot(src map[string]*SlashedEventRecord) map[crypto.Hash32]*SlashedEventRecord {
	out := make(map[crypto.Hash32]*SlashedEventRecord, len(src))
	for k, v := range src {
		if v == nil {
			continue
		}
		raw, err := hex.DecodeString(k)
		if err != nil || len(raw) != 32 {
			continue
		}
		var id crypto.Hash32
		copy(id[:], raw)
		cp := cloneSlashedEventRecord(v)
		cp.EventID = id
		out[id] = cp
	}
	return out
}

// StakeCollateralSlashOutputBlindV1 derives the deterministic Pedersen blinding
// factor for a slash-remainder output so both consensus and the owner wallet
// can independently verify and spend the 90% remainder without off-chain state.
func StakeCollateralSlashOutputBlindV1(
	genesis, eventID, txHash crypto.Hash32,
	outputIndex uint32,
) (crypto.BlindFactor, error) {
	if genesis == (crypto.Hash32{}) || eventID == (crypto.Hash32{}) || txHash == (crypto.Hash32{}) {
		return crypto.BlindFactor{}, fmt.Errorf("slash output blind: genesis, event and outpoint required")
	}
	var idx [4]byte
	binary.BigEndian.PutUint32(idx[:], outputIndex)
	digest := crypto.HashBytes(
		[]byte("aperod/stake-slash-output-blind/v1"),
		genesis[:], eventID[:], txHash[:], idx[:],
	)
	scalar := crypto.HashToScalar(digest[:], "aperod/stake-slash-output-blind-scalar/v1")
	if scalar == (crypto.Scalar32{}) {
		return crypto.BlindFactor{}, fmt.Errorf("slash output blind: zero scalar")
	}
	return crypto.BlindFactor(scalar), nil
}

// StakeCollateralSlashOutputTxPubKeyV1 derives a valid, deterministic curve
// point for TxPubKey on a slash-remainder output.
func StakeCollateralSlashOutputTxPubKeyV1(
	genesis, eventID, txHash crypto.Hash32,
	outputIndex uint32,
) (crypto.Point32, error) {
	if genesis == (crypto.Hash32{}) || eventID == (crypto.Hash32{}) || txHash == (crypto.Hash32{}) {
		return crypto.Point32{}, fmt.Errorf("slash output tx pubkey: genesis, event and outpoint required")
	}
	var idx [4]byte
	binary.BigEndian.PutUint32(idx[:], outputIndex)
	digest := crypto.HashBytes(
		[]byte("aperod/stake-slash-output-txpub/v1"),
		genesis[:], eventID[:], txHash[:], idx[:],
	)
	scalar := crypto.HashToScalar(digest[:], "aperod/stake-slash-output-txpub-scalar/v1")
	if scalar == (crypto.Scalar32{}) {
		return crypto.Point32{}, fmt.Errorf("slash output tx pubkey: zero scalar")
	}
	pub, err := crypto.PublicKeyFromPrivate(scalar)
	if err != nil || crypto.ValidateOutputPoints(pub, pub) != nil {
		return crypto.Point32{}, fmt.Errorf("slash output tx pubkey: unusable point")
	}
	return pub, nil
}

// IsStakeSlashSettlementExtraV1 reports whether extra carries the V1 magic.
func IsStakeSlashSettlementExtraV1(extra []byte) bool {
	return len(extra) >= 5 &&
		string(extra[:4]) == stakeSlashSettlementMagicV1 &&
		extra[4] == stakeSlashSettlementVersionV1
}

// EncodeStakeSlashSettlementExtraV1 encodes a canonical V1 settlement payload.
func EncodeStakeSlashSettlementExtraV1(p StakeSlashSettlementPayloadV1) ([]byte, error) {
	if p.Genesis == (crypto.Hash32{}) || p.EventID == (crypto.Hash32{}) || p.OffenseHeight == 0 {
		return nil, fmt.Errorf("stake slash settlement v1: genesis, event ID, and offense height required")
	}
	if err := crypto.ValidateValidatorPublicKey(p.ValidatorPub); err != nil {
		return nil, fmt.Errorf("stake slash settlement v1: invalid validator key: %w", err)
	}
	derivedEvent, err := SlashBlockEventID(p.Genesis, p.OffenseHeight, p.ValidatorPub)
	if err != nil || derivedEvent != p.EventID {
		return nil, fmt.Errorf("stake slash settlement v1: event ID mismatch")
	}
	proofBytes, err := p.SlashProof.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("stake slash settlement v1: invalid slash proof: %w", err)
	}
	if p.BatchCount == 0 || p.BatchIndex >= p.BatchCount {
		return nil, fmt.Errorf("stake slash settlement v1: invalid batch index %d/%d", p.BatchIndex, p.BatchCount)
	}
	if len(p.SourceLots) == 0 || len(p.SourceLots) > MaxSlashSettlementBatchLots {
		return nil, fmt.Errorf("stake slash settlement v1: source lot count %d out of range [1,%d]", len(p.SourceLots), MaxSlashSettlementBatchLots)
	}
	for i, lot := range p.SourceLots {
		if lot.TxHash == (crypto.Hash32{}) {
			return nil, fmt.Errorf("stake slash settlement v1: zero source lot hash at %d", i)
		}
		if i > 0 {
			prev := p.SourceLots[i-1]
			cmp := bytes.Compare(prev.TxHash[:], lot.TxHash[:])
			if cmp > 0 || (cmp == 0 && prev.OutputIndex >= lot.OutputIndex) {
				return nil, fmt.Errorf("stake slash settlement v1: source lots must be strictly sorted")
			}
		}
	}
	if p.TotalBurnNAPR > p.ExposureNAPR || p.BatchBurnNAPR > p.TotalBurnNAPR {
		return nil, fmt.Errorf("stake slash settlement v1: inconsistent burn totals")
	}

	out := make([]byte, stakeSlashSettlementHeaderSizeV1+len(p.SourceLots)*stakeSlashSettlementLotSizeV1)
	pos := 0
	copy(out[pos:pos+4], stakeSlashSettlementMagicV1)
	pos += 4
	out[pos] = stakeSlashSettlementVersionV1
	pos++
	copy(out[pos:pos+32], p.Genesis[:])
	pos += 32
	copy(out[pos:pos+32], p.EventID[:])
	pos += 32
	binary.BigEndian.PutUint64(out[pos:pos+8], p.OffenseHeight)
	pos += 8
	copy(out[pos:pos+32], p.ValidatorPub)
	pos += 32
	copy(out[pos:pos+SlashBlockProofSize], proofBytes)
	pos += SlashBlockProofSize
	binary.BigEndian.PutUint32(out[pos:pos+4], p.BatchIndex)
	pos += 4
	binary.BigEndian.PutUint32(out[pos:pos+4], p.BatchCount)
	pos += 4
	binary.BigEndian.PutUint64(out[pos:pos+8], p.ExposureNAPR)
	pos += 8
	binary.BigEndian.PutUint64(out[pos:pos+8], p.TotalBurnNAPR)
	pos += 8
	binary.BigEndian.PutUint64(out[pos:pos+8], p.BatchBurnNAPR)
	pos += 8
	binary.BigEndian.PutUint64(out[pos:pos+8], p.BatchRemainingNAPR)
	pos += 8
	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(p.SourceLots))) // #nosec G115 -- len(p.SourceLots) bounded to 1..MaxSlashSettlementBatchLots (16)
	pos += 2
	for _, lot := range p.SourceLots {
		copy(out[pos:pos+32], lot.TxHash[:])
		pos += 32
		binary.BigEndian.PutUint32(out[pos:pos+4], lot.OutputIndex)
		pos += 4
	}
	return out, nil
}

// DecodeStakeSlashSettlementExtraV1 decodes and validates canonical V1 framing.
func DecodeStakeSlashSettlementExtraV1(extra []byte) (StakeSlashSettlementPayloadV1, error) {
	if len(extra) < stakeSlashSettlementHeaderSizeV1 || !IsStakeSlashSettlementExtraV1(extra) {
		return StakeSlashSettlementPayloadV1{}, fmt.Errorf("stake slash settlement v1: invalid prefix or truncated payload")
	}
	pos := 5
	var p StakeSlashSettlementPayloadV1
	copy(p.Genesis[:], extra[pos:pos+32])
	pos += 32
	copy(p.EventID[:], extra[pos:pos+32])
	pos += 32
	p.OffenseHeight = binary.BigEndian.Uint64(extra[pos : pos+8])
	pos += 8
	p.ValidatorPub = append(crypto.ValidatorPubKey(nil), extra[pos:pos+32]...)
	pos += 32
	proof, err := DecodeSlashBlockProof(extra[pos : pos+SlashBlockProofSize])
	if err != nil {
		return StakeSlashSettlementPayloadV1{}, fmt.Errorf("stake slash settlement v1: decode slash proof: %w", err)
	}
	p.SlashProof = proof
	pos += SlashBlockProofSize
	p.BatchIndex = binary.BigEndian.Uint32(extra[pos : pos+4])
	pos += 4
	p.BatchCount = binary.BigEndian.Uint32(extra[pos : pos+4])
	pos += 4
	p.ExposureNAPR = binary.BigEndian.Uint64(extra[pos : pos+8])
	pos += 8
	p.TotalBurnNAPR = binary.BigEndian.Uint64(extra[pos : pos+8])
	pos += 8
	p.BatchBurnNAPR = binary.BigEndian.Uint64(extra[pos : pos+8])
	pos += 8
	p.BatchRemainingNAPR = binary.BigEndian.Uint64(extra[pos : pos+8])
	pos += 8
	lotCount := int(binary.BigEndian.Uint16(extra[pos : pos+2]))
	pos += 2
	if lotCount == 0 || lotCount > MaxSlashSettlementBatchLots {
		return StakeSlashSettlementPayloadV1{}, fmt.Errorf("stake slash settlement v1: invalid lot count %d", lotCount)
	}
	if len(extra) != pos+lotCount*stakeSlashSettlementLotSizeV1 {
		return StakeSlashSettlementPayloadV1{}, fmt.Errorf("stake slash settlement v1: trailing or missing lot bytes")
	}
	p.SourceLots = make([]UTXOKey, lotCount)
	for i := 0; i < lotCount; i++ {
		copy(p.SourceLots[i].TxHash[:], extra[pos:pos+32])
		pos += 32
		p.SourceLots[i].OutputIndex = binary.BigEndian.Uint32(extra[pos : pos+4])
		pos += 4
	}
	canonical, err := EncodeStakeSlashSettlementExtraV1(p)
	if err != nil || !bytes.Equal(canonical, extra) {
		return StakeSlashSettlementPayloadV1{}, fmt.Errorf("stake slash settlement v1: non-canonical encoding")
	}
	return p, nil
}

func decodeStakeSlashSettlementTransactionV1(tx Transaction) (StakeSlashSettlementPayloadV1, error) {
	if tx.Version != TxVersionStakeSlashSettlement || len(tx.Inputs) != 0 ||
		tx.Fee != 0 || tx.FeeCommit != (crypto.Commitment{}) ||
		len(tx.Signatures) != 0 || len(tx.CLSAGSignatures) != 0 || tx.AVM != nil {
		return StakeSlashSettlementPayloadV1{}, fmt.Errorf("stake slash settlement v1: non-canonical transaction envelope")
	}
	payload, err := DecodeStakeSlashSettlementExtraV1(tx.Extra)
	if err != nil {
		return StakeSlashSettlementPayloadV1{}, err
	}
	if len(tx.Outputs) > MaxSlashSettlementBatchLots || len(tx.Outputs) > len(payload.SourceLots) {
		return StakeSlashSettlementPayloadV1{}, fmt.Errorf("stake slash settlement v1: invalid output count %d", len(tx.Outputs))
	}
	if len(tx.RangeProofs) != len(tx.Outputs) {
		return StakeSlashSettlementPayloadV1{}, fmt.Errorf("stake slash settlement v1: %d range proofs for %d outputs", len(tx.RangeProofs), len(tx.Outputs))
	}
	for i, out := range tx.Outputs {
		if out.AmountBinding == nil {
			return StakeSlashSettlementPayloadV1{}, fmt.Errorf("stake slash settlement v1: output %d missing amount binding", i)
		}
		if out.EncAmount != ([8]byte{}) {
			return StakeSlashSettlementPayloadV1{}, fmt.Errorf("stake slash settlement v1: output %d must not carry legacy EncAmount", i)
		}
		if tx.RangeProofs[i] == nil {
			return StakeSlashSettlementPayloadV1{}, fmt.Errorf("stake slash settlement v1: output %d missing range proof", i)
		}
	}
	return payload, nil
}

// BuildStakeSlashSettlementTxsV1 constructs the exact canonical sequence of
// batch settlement transactions for one authenticated double-sign offense.
// Every retained collateral lot must have completed V2 owner-authorized
// recovery migration so the 90% remainder is owner-spendable.
func BuildStakeSlashSettlementTxsV1(
	genesis crypto.Hash32,
	proof SlashBlockProof,
	entry *ValidatorEntry,
	utxos *UTXOSet,
) ([]Transaction, error) {
	if genesis == (crypto.Hash32{}) || entry == nil || utxos == nil {
		return nil, fmt.Errorf("stake slash settlement builder: genesis, entry, and UTXO set required")
	}
	if err := proof.checkShape(); err != nil {
		return nil, fmt.Errorf("stake slash settlement builder: %w", err)
	}
	if !bytes.Equal(entry.PubKey, proof.First.ValidatorPub) {
		return nil, fmt.Errorf("stake slash settlement builder: validator mismatch")
	}
	if entry.Seeded || !entry.StakeDepositIndexComplete || len(entry.CollateralLots) == 0 {
		return nil, fmt.Errorf("stake slash settlement builder: complete real collateral lots required")
	}
	eventID, err := SlashBlockEventID(genesis, proof.First.Height, proof.First.ValidatorPub)
	if err != nil {
		return nil, err
	}
	exposure, totalBurn, cuts, err := planStakeCollateralSlashLots(entry.CollateralLots)
	if err != nil {
		return nil, err
	}
	for _, cut := range cuts {
		if cut.lot.MigrationVersion != 2 ||
			cut.lot.RecoveryOneTimePub == (crypto.Point32{}) {
			return nil, fmt.Errorf("stake slash settlement builder: lot %x:%d lacks V2 owner recovery migration",
				cut.lot.TxHash[:8], cut.lot.OutputIndex)
		}
		if !utxos.IsStaked(cut.lot.TxHash, cut.lot.OutputIndex) {
			return nil, fmt.Errorf("stake slash settlement builder: lot %x:%d is not retained in staked UTXOs",
				cut.lot.TxHash[:8], cut.lot.OutputIndex)
		}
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
			sourceLots[i] = UTXOKey{TxHash: cut.lot.TxHash, OutputIndex: cut.lot.OutputIndex}
			batchBurn += cut.burn
			batchRemaining += cut.remaining
			if cut.remaining == 0 {
				continue
			}
			outPub, err := StakeCollateralSlashOutputPublicV2(
				cut.lot.RecoveryOneTimePub, eventID, cut.lot.TxHash, cut.lot.OutputIndex,
			)
			if err != nil {
				return nil, err
			}
			txPub, err := StakeCollateralSlashOutputTxPubKeyV1(
				genesis, eventID, cut.lot.TxHash, cut.lot.OutputIndex,
			)
			if err != nil {
				return nil, err
			}
			blind, err := StakeCollateralSlashOutputBlindV1(
				genesis, eventID, cut.lot.TxHash, cut.lot.OutputIndex,
			)
			if err != nil {
				return nil, err
			}
			binding, commit, err := crypto.CreateAmountBinding(cut.remaining, blind, outPub)
			if err != nil {
				return nil, fmt.Errorf("stake slash settlement builder: amount binding: %w", err)
			}
			rp, err := crypto.ProveRange(cut.remaining, blind)
			if err != nil {
				return nil, fmt.Errorf("stake slash settlement builder: range proof: %w", err)
			}
			outputs = append(outputs, Output{
				OneTimePub:    outPub,
				TxPubKey:      txPub,
				AmountCommit:  commit,
				AmountBinding: binding,
			})
			rangeProofs = append(rangeProofs, rp)
		}
		payload := StakeSlashSettlementPayloadV1{
			Genesis:            genesis,
			EventID:            eventID,
			OffenseHeight:      proof.First.Height,
			ValidatorPub:       append(crypto.ValidatorPubKey(nil), entry.PubKey...),
			SlashProof:         proof,
			BatchIndex:         batchIdx,
			BatchCount:         batchCount,
			ExposureNAPR:       exposure,
			TotalBurnNAPR:      totalBurn,
			BatchBurnNAPR:      batchBurn,
			BatchRemainingNAPR: batchRemaining,
			SourceLots:         sourceLots,
		}
		extra, err := EncodeStakeSlashSettlementExtraV1(payload)
		if err != nil {
			return nil, err
		}
		txs = append(txs, Transaction{
			Version:     TxVersionStakeSlashSettlement,
			Outputs:     outputs,
			RangeProofs: rangeProofs,
			Extra:       extra,
		})
	}
	return txs, nil
}

// ConfigureStakeSlashSettlementV1 binds canonical 10% collateral slash
// settlement to one chain and an explicit, disabled-by-default activation
// height. It must follow V2 collateral migration activation.
func (r *ValidatorRegistry) ConfigureStakeSlashSettlementV1(genesis crypto.Hash32, activation uint64) error {
	if genesis == (crypto.Hash32{}) || activation == 0 {
		return fmt.Errorf("stake slash settlement v1: genesis and activation height required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stakeCollateralMigrationActivation == 0 || r.stakeCollateralMigrationGenesis != genesis ||
		activation < r.stakeCollateralMigrationActivation {
		return fmt.Errorf("stake slash settlement v1: matching collateral migration binding and non-earlier activation required")
	}
	if r.stakeSlashSettlementActivation != 0 &&
		(r.stakeSlashSettlementActivation != activation || r.stakeSlashSettlementGenesis != genesis) {
		return fmt.Errorf("stake slash settlement v1: conflicting activation binding")
	}
	r.stakeSlashSettlementGenesis = genesis
	r.stakeSlashSettlementActivation = activation
	return nil
}

// StakeSlashSettlementV1Activation returns the configured activation height
// (0 = disabled).
func (r *ValidatorRegistry) StakeSlashSettlementV1Activation() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.stakeSlashSettlementActivation
}

// SetSlashProofVerifier wires the consensus-level SlashBlockProof verifier
// (which checks canonical parent, historical committee, both block bodies, and
// retained collateral). Without a verifier, live settlement fails closed.
func (r *ValidatorRegistry) SetSlashProofVerifier(fn func(proof SlashBlockProof, inclusionHeight uint64) (VerifiedSlashBlockProof, error)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.slashProofVerifier = fn
}

// GetSlashedEvent returns an owned copy of one slash settlement record.
func (r *ValidatorRegistry) GetSlashedEvent(eventID crypto.Hash32) (SlashedEventRecord, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.slashedEvents[eventID]
	if !ok || rec == nil {
		return SlashedEventRecord{}, false
	}
	return *cloneSlashedEventRecord(rec), true
}

func (r *ValidatorRegistry) hasPendingSlashLocked(pubHex string) bool {
	for _, rec := range r.slashedEvents {
		if rec != nil && !rec.Completed && rec.ValidatorPub.Hex() == pubHex {
			return true
		}
	}
	return false
}

func validateStakeSlashSettlementOutputs(
	payload StakeSlashSettlementPayloadV1,
	tx Transaction,
	batchCuts []stakeCollateralLotSlashCut,
) error {
	var expectedBurn, expectedRemaining uint64
	outIdx := 0
	for _, cut := range batchCuts {
		var carry uint64
		expectedBurn, carry = bits.Add64(expectedBurn, cut.burn, 0)
		if carry != 0 {
			return fmt.Errorf("stake slash settlement v1: batch burn overflow")
		}
		expectedRemaining, carry = bits.Add64(expectedRemaining, cut.remaining, 0)
		if carry != 0 {
			return fmt.Errorf("stake slash settlement v1: batch remaining overflow")
		}
		if cut.remaining == 0 {
			continue
		}
		if outIdx >= len(tx.Outputs) {
			return fmt.Errorf("stake slash settlement v1: missing remainder output for lot %x:%d",
				cut.lot.TxHash[:8], cut.lot.OutputIndex)
		}
		out := tx.Outputs[outIdx]
		outPub, err := StakeCollateralSlashOutputPublicV2(
			cut.lot.RecoveryOneTimePub, payload.EventID, cut.lot.TxHash, cut.lot.OutputIndex,
		)
		if err != nil || out.OneTimePub != outPub {
			return fmt.Errorf("stake slash settlement v1: output %d public key mismatch", outIdx)
		}
		txPub, err := StakeCollateralSlashOutputTxPubKeyV1(
			payload.Genesis, payload.EventID, cut.lot.TxHash, cut.lot.OutputIndex,
		)
		if err != nil || out.TxPubKey != txPub {
			return fmt.Errorf("stake slash settlement v1: output %d tx pubkey mismatch", outIdx)
		}
		blind, err := StakeCollateralSlashOutputBlindV1(
			payload.Genesis, payload.EventID, cut.lot.TxHash, cut.lot.OutputIndex,
		)
		if err != nil {
			return err
		}
		expectedCommit, err := crypto.Commit(cut.remaining, blind)
		if err != nil || out.AmountCommit != expectedCommit {
			return fmt.Errorf("stake slash settlement v1: output %d amount commitment mismatch", outIdx)
		}
		ok, err := crypto.VerifyRangeStrict(tx.RangeProofs[outIdx])
		if err != nil || !ok || tx.RangeProofs[outIdx].ValueCommit != out.AmountCommit {
			return fmt.Errorf("stake slash settlement v1: output %d invalid range proof", outIdx)
		}
		ok, err = crypto.VerifyAmountBindingStrict(out.AmountCommit, out.OneTimePub, out.AmountBinding)
		if err != nil || !ok {
			return fmt.Errorf("stake slash settlement v1: output %d invalid amount binding", outIdx)
		}
		outIdx++
	}
	if outIdx != len(tx.Outputs) {
		return fmt.Errorf("stake slash settlement v1: unexpected extra outputs (%d != %d)", len(tx.Outputs), outIdx)
	}
	if payload.BatchBurnNAPR != expectedBurn || payload.BatchRemainingNAPR != expectedRemaining {
		return fmt.Errorf("stake slash settlement v1: batch totals mismatch")
	}
	return nil
}

func (r *ValidatorRegistry) validateStakeSlashSettlement(
	tx Transaction,
	height uint64,
	entry *ValidatorEntry,
	existing *SlashedEventRecord,
	genesis crypto.Hash32,
	activation uint64,
	v2Activation uint64,
	utxos *UTXOSet,
	verifier func(proof SlashBlockProof, inclusionHeight uint64) (VerifiedSlashBlockProof, error),
	isReplay bool,
) (StakeSlashSettlementPayloadV1, []stakeCollateralLotSlashCut, error) {
	payload, err := decodeStakeSlashSettlementTransactionV1(tx)
	if err != nil {
		return StakeSlashSettlementPayloadV1{}, nil, err
	}
	if v2Activation != 0 && height >= v2Activation {
		return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: superseded by v2 at height %d", v2Activation)
	}
	if activation == 0 || height < activation || payload.Genesis != genesis {
		return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: not configured, pre-activation, or cross-chain")
	}
	if entry == nil || entry.Seeded || !entry.StakeDepositIndexComplete || len(entry.CollateralLots) == 0 {
		return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: complete real collateral required")
	}
	if !bytes.Equal(entry.PubKey, payload.ValidatorPub) {
		return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: validator mismatch")
	}
	if existing != nil {
		if existing.Completed {
			return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: offense %x already settled", payload.EventID[:8])
		}
		if payload.BatchIndex != existing.CompletedBatches ||
			payload.BatchCount != existing.TotalBatches ||
			payload.ExposureNAPR != existing.ExposureNAPR ||
			payload.TotalBurnNAPR != existing.TotalBurnNAPR ||
			payload.OffenseHeight != existing.OffenseHeight {
			return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: inconsistent batch continuation")
		}
	} else if payload.BatchIndex != 0 {
		return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: first batch must have index 0")
	}

	if !isReplay {
		if verifier == nil {
			return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: slash proof verifier not configured")
		}
		verified, err := verifier(payload.SlashProof, height)
		if err != nil {
			return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: slash proof rejected: %w", err)
		}
		if !verified.FullBodiesVerified() {
			return StakeSlashSettlementPayloadV1{}, nil,
				fmt.Errorf("stake slash settlement v1: full candidate bodies were not authenticated by historical replay")
		}
		if verified.EventID() != payload.EventID {
			return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: verified event ID mismatch")
		}
		if utxos == nil {
			return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: UTXO set unavailable")
		}
	}

	exposure, totalBurn, allCuts, err := planStakeCollateralSlashLots(entry.CollateralLots)
	if err != nil {
		return StakeSlashSettlementPayloadV1{}, nil, err
	}
	expectedBatchCount := uint32((len(allCuts) + MaxSlashSettlementBatchLots - 1) / MaxSlashSettlementBatchLots) // #nosec G115 -- bounded by collateral lot count
	if payload.BatchCount != expectedBatchCount ||
		payload.ExposureNAPR != exposure ||
		payload.TotalBurnNAPR != totalBurn {
		return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: batch count or aggregate burn mismatch")
	}
	start := int(payload.BatchIndex) * MaxSlashSettlementBatchLots
	end := start + MaxSlashSettlementBatchLots
	if end > len(allCuts) {
		end = len(allCuts)
	}
	batchCuts := allCuts[start:end]
	if len(payload.SourceLots) != len(batchCuts) {
		return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: source lot count mismatch")
	}
	for i, cut := range batchCuts {
		wantKey := UTXOKey{TxHash: cut.lot.TxHash, OutputIndex: cut.lot.OutputIndex}
		if payload.SourceLots[i] != wantKey {
			return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: source lot %d outpoint mismatch", i)
		}
		if cut.lot.MigrationVersion != 2 ||
			cut.lot.RecoveryOneTimePub == (crypto.Point32{}) {
			return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: lot %x:%d lacks V2 owner recovery key",
				cut.lot.TxHash[:8], cut.lot.OutputIndex)
		}
		if !isReplay && !utxos.IsStaked(cut.lot.TxHash, cut.lot.OutputIndex) {
			return StakeSlashSettlementPayloadV1{}, nil, fmt.Errorf("stake slash settlement v1: lot %x:%d not retained in staked UTXOs",
				cut.lot.TxHash[:8], cut.lot.OutputIndex)
		}
	}
	if err := validateStakeSlashSettlementOutputs(payload, tx, batchCuts); err != nil {
		return StakeSlashSettlementPayloadV1{}, nil, err
	}
	return payload, batchCuts, nil
}

func (r *ValidatorRegistry) applyStakeSlashSettlementLocked(
	tx Transaction,
	height uint64,
	isReplay bool,
) ([]*UTXO, error) {
	payload, err := decodeStakeSlashSettlementTransactionV1(tx)
	if err != nil {
		return nil, err
	}
	key := payload.ValidatorPub.Hex()
	entry := r.validators[key]
	if r.slashedEvents == nil {
		r.slashedEvents = make(map[crypto.Hash32]*SlashedEventRecord)
	}
	existing := r.slashedEvents[payload.EventID]
	payload, batchCuts, err := r.validateStakeSlashSettlement(
		tx, height, entry, existing,
		r.stakeSlashSettlementGenesis, r.stakeSlashSettlementActivation,
		r.stakeSlashSettlementV2Activation,
		r.utxos, r.slashProofVerifier, isReplay,
	)
	if err != nil {
		return nil, err
	}

	var consumed []*UTXO
	if r.utxos != nil {
		for _, cut := range batchCuts {
			if isReplay {
				r.utxos.ConsumeStakedForSlashKnown(cut.lot.TxHash, cut.lot.OutputIndex)
			} else {
				u, cErr := r.utxos.ConsumeStakedForSlash(cut.lot.TxHash, cut.lot.OutputIndex)
				if cErr != nil {
					for _, prev := range consumed {
						r.utxos.RestoreStakedFromSlash(prev)
					}
					return nil, fmt.Errorf("stake slash settlement v1: consume staked collateral: %w", cErr)
				}
				consumed = append(consumed, u)
			}
		}
	}

	// Lots migrated before migration burned the image are closed here.
	images := make([]crypto.KeyImage, 0, len(batchCuts))
	for _, cut := range batchCuts {
		images = append(images, cut.lot.OwnerKeyImage)
	}
	if err := r.burnCollateralKeyImagesLocked(images); err != nil {
		for _, prev := range consumed {
			r.utxos.RestoreStakedFromSlash(prev)
		}
		return nil, fmt.Errorf("stake slash settlement v1: %w", err)
	}

	rec := existing
	if rec == nil {
		rec = &SlashedEventRecord{
			EventID:         payload.EventID,
			ValidatorPub:    append(crypto.ValidatorPubKey(nil), payload.ValidatorPub...),
			OffenseHeight:   payload.OffenseHeight,
			InclusionHeight: height,
			ExposureNAPR:    payload.ExposureNAPR,
			TotalBurnNAPR:   payload.TotalBurnNAPR,
			TotalBatches:    payload.BatchCount,
		}
		r.slashedEvents[payload.EventID] = rec
	}
	rec.SettledBurnNAPR += payload.BatchBurnNAPR
	rec.CompletedBatches++
	rec.SettledLots = append(rec.SettledLots, payload.SourceLots...)

	if rec.CompletedBatches == rec.TotalBatches {
		if rec.SettledBurnNAPR != rec.TotalBurnNAPR {
			for _, prev := range consumed {
				r.utxos.RestoreStakedFromSlash(prev)
			}
			return nil, fmt.Errorf("stake slash settlement v1: final burn total %d != expected %d",
				rec.SettledBurnNAPR, rec.TotalBurnNAPR)
		}
		rec.Completed = true
		settledSet := make(map[UTXOKey]struct{}, len(rec.SettledLots))
		for _, k := range rec.SettledLots {
			settledSet[k] = struct{}{}
		}
		remainingLots := make([]StakeCollateralLot, 0, len(entry.CollateralLots))
		for _, lot := range entry.CollateralLots {
			if _, settled := settledSet[UTXOKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex}]; !settled {
				remainingLots = append(remainingLots, lot)
			}
		}
		entry.CollateralLots = remainingLots
		entry.StakeNAPR = 0
		entry.UnbondingQueue = nil
		entry.Status = ValidatorExited
		entry.UnbondEndBlock = 0
	}
	return consumed, nil
}

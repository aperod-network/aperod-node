package core

import (
	"bytes"
	"fmt"
	"math"
	"math/bits"

	"github.com/aperod/aperod/crypto"
)

// RetainedSlashCollateralState owns one immutable collateral view at a known
// canonical parent. Its constructor verifies registry/UTXO consistency, not
// chain provenance. A trusted caller must first restore BOTH snapshots from
// that authenticated parent, with complete deposit and spentness replay.
// This view is neither a monetary transition nor a canonical debit receipt.
type RetainedSlashCollateralState struct {
	genesis      crypto.Hash32
	parent       crypto.Hash32
	height       uint64
	validator    crypto.ValidatorPubKey
	lots         []StakeCollateralLot
	retainedNAPR uint64
}

// StakeCollateralPenaltyCut is the deterministic accounting split for one
// retained source outpoint. It is a calculation only and does not consume the
// source, create an output, authorize a penalty, or persist a burn.
type StakeCollateralPenaltyCut struct {
	Source        UTXOKey
	BurnNAPR      uint64
	RemainingNAPR uint64
}

// NewRetainedSlashCollateralState examines actual staked outputs, independently
// of nominal eligibility and unbonding metadata. In particular, legacy epoch
// cleanup can discard a matured request without releasing its backing output.
//
// Callers must not mutate input snapshots while this function copies them.
// Old/incomplete collateral indexes fail closed; synthetic/genesis balances
// are never accepted as a substitute for verifiable backing outputs.
func NewRetainedSlashCollateralState(genesis, parent crypto.Hash32, parentHeight uint64,
	entry *ValidatorEntry, snapshot UTXOSnapshot) (*RetainedSlashCollateralState, error) {
	fail := func(reason string) (*RetainedSlashCollateralState, error) {
		return nil, fmt.Errorf("slash collateral: %s", reason)
	}
	if genesis == (crypto.Hash32{}) || parent == (crypto.Hash32{}) || parentHeight == math.MaxUint64 {
		return fail("authenticated chain and includable parent required")
	}
	if entry == nil || entry.Seeded || !entry.StakeDepositIndexComplete ||
		len(entry.CollateralLots) == 0 {
		return fail("complete real-deposit collateral required")
	}
	if err := crypto.ValidateValidatorPublicKey(entry.PubKey); err != nil {
		return fail("invalid validator identity")
	}
	switch entry.Status {
	case ValidatorPending, ValidatorActive, ValidatorUnbonding, ValidatorExited:
	default:
		return fail("unknown validator status")
	}
	// Own all retained state. No returned method reads caller-owned slices.
	state := &RetainedSlashCollateralState{genesis: genesis, parent: parent, height: parentHeight,
		validator: append(crypto.ValidatorPubKey(nil), entry.PubKey...),
		lots:      append([]StakeCollateralLot(nil), entry.CollateralLots...)}
	lots := append([]StakeCollateralLot(nil), entry.CollateralLots...)
	staked := make(map[UTXOKey]UTXO, len(snapshot.StakedUTXOs))
	stakedPublics := make(map[crypto.Point32]int, len(snapshot.StakedUTXOs))
	for _, u := range snapshot.StakedUTXOs {
		if u == nil {
			return fail("nil staked output")
		}
		key := UTXOKey{TxHash: u.TxHash, OutputIndex: u.OutputIndex}
		if _, duplicate := staked[key]; duplicate {
			return fail("duplicate staked output")
		}
		staked[key] = *u
		stakedPublics[u.OneTimePub]++
	}
	selected := make(map[UTXOKey]struct{}, len(lots))
	selectedPublics := make(map[crypto.Point32]struct{}, len(lots))
	for _, lot := range lots {
		key := UTXOKey{TxHash: lot.TxHash, OutputIndex: lot.OutputIndex}
		if lot.TxHash == (crypto.Hash32{}) || lot.Amount == 0 ||
			lot.DepositHeight == 0 || lot.DepositHeight > parentHeight {
			return fail("invalid collateral deposit")
		}
		if _, duplicate := selected[key]; duplicate {
			return fail("duplicate collateral outpoint")
		}
		selected[key] = struct{}{}
		u, present := staked[key]
		if !present || u.BlockHeight > lot.DepositHeight || u.ProtocolLocked {
			return fail("collateral not retained as its original staking output")
		}
		if err := crypto.ValidateOutputPoints(u.OneTimePub, u.TxPubKey); err != nil {
			return fail("collateral output keys are invalid or unavailable")
		}
		if stakedPublics[u.OneTimePub] != 1 {
			return fail("collateral public key identifies multiple retained outpoints")
		}
		selectedPublics[u.OneTimePub] = struct{}{}
		commitment, err := crypto.Commit(lot.Amount, lot.Blind)
		if err != nil || commitment != u.AmountCommit {
			return fail("collateral opening does not match original output")
		}
		var carry uint64
		state.retainedNAPR, carry = bits.Add64(state.retainedNAPR, lot.Amount, 0)
		if carry != 0 {
			return fail("retained collateral total overflows uint64")
		}
	}
	// A retained output cannot simultaneously be active/spent. In particular,
	// UnmarkStaked is rollback, not authority to slash the resulting active UTXO.
	for _, records := range [][]*UTXO{snapshot.ActiveUTXOs, snapshot.SpentDecoys} {
		for _, u := range records {
			if u == nil {
				return fail("nil active or spent output")
			}
			if _, duplicate := selected[UTXOKey{TxHash: u.TxHash, OutputIndex: u.OutputIndex}]; duplicate {
				return fail("collateral also occurs in an active or spent index")
			}
			if _, duplicate := selectedPublics[u.OneTimePub]; duplicate {
				return fail("collateral public key also occurs in an active or spent index")
			}
		}
	}
	nominal := entry.StakeNAPR
	for _, requests := range [][]UnbondingEntry{entry.UnbondingQueue, entry.MaturedUnbondingQueue} {
		for _, request := range requests {
			var carry uint64
			nominal, carry = bits.Add64(nominal, request.Amount, 0)
			if carry != 0 {
				return fail("nominal collateral total overflows uint64")
			}
		}
	}
	if nominal > state.retainedNAPR {
		return fail("nominal stake or withdrawal exceeds actual backing")
	}
	// A larger backed total is allowed for historical snapshots whose matured
	// partial-withdrawal metadata was already discarded before this retention
	// field existed.
	return state, nil
}

// ValidateRetainedCollateral implements the mandatory read-only retention
// callback. It has no age cutoff and rejects state from another parent.
// At least one corresponding deposit must still exist from the offense era:
// fresh collateral deposited only after an old exit does not revive that offense.
func (s *RetainedSlashCollateralState) ValidateRetainedCollateral(parent crypto.Hash32, height uint64,
	validator crypto.ValidatorPubKey, offenseHeight uint64) error {
	if s == nil || s.parent != parent || s.height != height || s.genesis == (crypto.Hash32{}) ||
		!bytes.Equal(s.validator, validator) || offenseHeight == 0 || offenseHeight > height {
		return fmt.Errorf("slash collateral: mismatched immutable inclusion state")
	}
	for _, lot := range s.lots {
		if lot.DepositHeight <= offenseHeight {
			return nil
		}
	}
	return fmt.Errorf("slash collateral: no corresponding deposit remains retained")
}

// RetainedNAPR is backed exposure, not a spendable balance or debit receipt.
func (s *RetainedSlashCollateralState) RetainedNAPR() uint64 {
	if s == nil {
		return 0
	}
	return s.retainedNAPR
}

// CollateralLots returns owned exact outpoint/opening records from this
// inclusion-parent view. Callers cannot mutate the pinned collateral evidence.
func (s *RetainedSlashCollateralState) CollateralLots() []StakeCollateralLot {
	if s == nil {
		return nil
	}
	return append([]StakeCollateralLot(nil), s.lots...)
}

// OffenseRetainedNAPR returns only the collateral still retained at this view
// that was deposited no later than the offense. Later top-ups cannot increase
// an earlier offense's penalty exposure.
func (s *RetainedSlashCollateralState) OffenseRetainedNAPR(offenseHeight uint64) (uint64, error) {
	if s == nil || offenseHeight == 0 || offenseHeight > s.height || len(s.lots) == 0 {
		return 0, fmt.Errorf("stake penalty exposure: pinned collateral and offense height required")
	}
	var exposure uint64
	for _, lot := range s.lots {
		if lot.DepositHeight > offenseHeight {
			continue
		}
		next, carry := bits.Add64(exposure, lot.Amount, 0)
		if carry != 0 {
			return 0, fmt.Errorf("stake penalty exposure: total overflows uint64")
		}
		exposure = next
	}
	if exposure == 0 {
		return 0, fmt.Errorf("stake penalty exposure: no retained collateral existed at offense")
	}
	return exposure, nil
}

// PlanPenaltyAtOffense allocates a caller-selected aggregate nAPRO amount only
// across exact outpoints retained from the offense era. The caller remains
// responsible for independently authorizing and atomically applying any
// resulting consensus transition.
func (s *RetainedSlashCollateralState) PlanPenaltyAtOffense(
	offenseHeight, penalty uint64,
) (uint64, []StakeCollateralPenaltyCut, error) {
	if s == nil || offenseHeight == 0 || offenseHeight > s.height || len(s.lots) == 0 {
		return 0, nil, fmt.Errorf("stake penalty plan: pinned collateral and offense height required")
	}
	eligible := make([]StakeCollateralLot, 0, len(s.lots))
	for _, lot := range s.lots {
		if lot.DepositHeight <= offenseHeight {
			eligible = append(eligible, lot)
		}
	}
	exposure, cuts, err := planStakeCollateralPenaltyLots(eligible, penalty)
	if err != nil {
		return 0, nil, err
	}
	planned := make([]StakeCollateralPenaltyCut, len(cuts))
	for i, cut := range cuts {
		planned[i] = StakeCollateralPenaltyCut{
			Source:        UTXOKey{TxHash: cut.lot.TxHash, OutputIndex: cut.lot.OutputIndex},
			BurnNAPR:      cut.burn,
			RemainingNAPR: cut.remaining,
		}
	}
	return exposure, planned, nil
}

// RetainedStakeSlashPreview is a pure calculation tied to verified evidence
// and backed collateral at one inclusion parent. It is NOT a debit, replay
// fence, burn receipt, eligibility update, or spendable replacement output.
type RetainedStakeSlashPreview struct {
	EventID         crypto.Hash32
	ParentHash      crypto.Hash32
	InclusionHeight uint64
	ExposureNAPR    uint64
	BurnNAPR        uint64
	RemainingNAPR   uint64
}

// PreviewSlash calculates only the immediate 1/4096 base penalty for verified
// double-block-sign evidence. It includes actually retained offense-era lots,
// including collateral hidden by legacy queue metadata cleanup, and excludes
// later top-ups. It is not the delayed correlation settlement, an inactivity
// debit, or an applied state transition.
func (s *RetainedSlashCollateralState) PreviewSlash(proof VerifiedSlashBlockProof) (RetainedStakeSlashPreview, error) {
	if !proof.FullBodiesVerified() {
		return RetainedStakeSlashPreview{}, fmt.Errorf("stake slash preview: full candidate bodies were not authenticated by historical replay")
	}
	if s == nil || proof.eventID == (crypto.Hash32{}) || proof.genesis != s.genesis ||
		proof.inclusionHeight == 0 {
		return RetainedStakeSlashPreview{}, fmt.Errorf("stake slash preview: authenticated chain-bound proof required")
	}
	if err := s.ValidateRetainedCollateral(proof.inclusionParent, proof.inclusionHeight-1,
		proof.proof.First.ValidatorPub, proof.proof.First.Height); err != nil {
		return RetainedStakeSlashPreview{}, err
	}
	exposure, err := s.OffenseRetainedNAPR(proof.proof.First.Height)
	if err != nil {
		return RetainedStakeSlashPreview{}, err
	}
	basePenalty := ValidatorDoubleBlockBasePenaltyNAPR(exposure)
	if _, _, err := s.PlanPenaltyAtOffense(proof.proof.First.Height, basePenalty); err != nil {
		return RetainedStakeSlashPreview{}, err
	}
	return RetainedStakeSlashPreview{EventID: proof.eventID, ParentHash: proof.inclusionParent,
		InclusionHeight: proof.inclusionHeight, ExposureNAPR: exposure,
		BurnNAPR: basePenalty, RemainingNAPR: exposure - basePenalty}, nil
}

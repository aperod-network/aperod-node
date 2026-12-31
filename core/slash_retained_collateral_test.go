package core

import (
	"encoding/json"
	"math"
	"reflect"
	"testing"

	"github.com/aperod/aperod/crypto"
)

// This fixture executes the real key-image/DLEQ staking path against a genuine
// fixture-mint output. It does not claim historical snapshot provenance or an
// implemented canonical withdrawal/slash transition.
func retainedSlashCollateralFixture(t *testing.T, signingKey ...crypto.ValidatorPrivKey) (*ValidatorRegistry, *UTXOSet, crypto.ValidatorPubKey) {
	t.Helper()
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(signingKey) != 0 {
		private, public = signingKey[0], signingKey[0].Public()
	}
	owner, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	const amount = MinStakeNAPR
	mint, err := BuildMintTx(crypto.AddressFromKeys(crypto.MainnetByte, owner), amount, 1)
	if err != nil {
		t.Fatal(err)
	}
	utxos := NewUTXOSet()
	if err := utxos.ApplyBlock(&Block{Header: BlockHeader{Height: 1}, Txs: []Transaction{*mint}}); err != nil {
		t.Fatal(err)
	}
	blind, err := crypto.DeterministicMintBlindV2(owner.Spend.Public, amount, 1)
	if err != nil {
		t.Fatal(err)
	}
	oneTimePrivate, err := crypto.AddScalars(owner.Spend.Private, crypto.ScalarFromUint64(1))
	if err != nil {
		t.Fatal(err)
	}
	context := StakeKeyImageProofContext(StakeDeposit, public, amount, mint.Hash(), 0, blind)
	keyImage, proof, err := crypto.ProveKeyImage(oneTimePrivate, mint.Outputs[0].OneTimePub, context)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := private.Sign(StakeSignMsgV2(StakeDeposit, public, amount, mint.Hash(), 0))
	if err != nil {
		t.Fatal(err)
	}
	extra, err := EncodeStakeExtraV4(StakeDeposit, public, amount, signature, mint.Hash(), 0, blind, keyImage, proof)
	if err != nil {
		t.Fatal(err)
	}
	tx := Transaction{Version: TxVersionStake, Extra: extra}
	registry := NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	if err := registry.ConfigureStakeKeyImageV4(2); err != nil {
		t.Fatal(err)
	}
	if err := registry.ValidateBlockStakeTxs([]Transaction{tx}, 2); err != nil {
		t.Fatalf("genuine funded stake failed preflight: %v", err)
	}
	block := &Block{Header: BlockHeader{Height: 2}, Txs: []Transaction{tx}}
	if err := utxos.ApplyBlock(block); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.ApplyBlockStakeTxs(block.Txs, block.Header.Height); err != nil {
		t.Fatal(err)
	}
	return registry, utxos, public
}

func TestRetainedSlashCollateralUsesActualOutputsNotExitOrQueueExpiry(t *testing.T) {
	registry, utxos, public := retainedSlashCollateralFixture(t)
	entry := registry.TakeSnapshot().Validators[public.Hex()]
	parent := crypto.HashStr("retained-parent")
	genesis := crypto.HashStr("retained-genesis")
	for _, status := range []ValidatorStatus{ValidatorPending, ValidatorActive, ValidatorUnbonding, ValidatorExited} {
		entry.Status = status
		entry.UnbondEndBlock = 3
		// Simulate metadata expiry only: the actual staking output is unchanged.
		entry.StakeNAPR = 0
		entry.UnbondingQueue = nil
		state, err := NewRetainedSlashCollateralState(genesis, parent, math.MaxUint64-1, entry, utxos.TakeSnapshot())
		if err != nil || state.RetainedNAPR() != MinStakeNAPR {
			t.Fatalf("status %d hid actually retained collateral: state=%+v err=%v", status, state, err)
		}
		if err := state.ValidateRetainedCollateral(parent, math.MaxUint64-1, public, 2); err != nil {
			t.Fatalf("long delay expired a still-retained deposit: %v", err)
		}
	}
	lot := entry.CollateralLots[0]
	// A backing output absent from the staking index must fail closed even if
	// registry metadata still says that the original lot is present.
	utxos.UnmarkStaked(lot.TxHash, lot.OutputIndex)
	if state, err := NewRetainedSlashCollateralState(genesis, parent, 100, entry, utxos.TakeSnapshot()); err == nil || state != nil {
		t.Fatal("a no-longer-staked output authorized retained collateral")
	}
}

func TestRetainedSlashCollateralCountsMaturedClaimsWithoutUnlockingThem(t *testing.T) {
	registry, utxos, public := retainedSlashCollateralFixture(t)
	entry := registry.TakeSnapshot().Validators[public.Hex()]
	entry.StakeNAPR = MinStakeNAPR / 2
	entry.MaturedUnbondingQueue = []UnbondingEntry{{
		Amount: MinStakeNAPR / 2, EndBlock: 3,
	}}
	state, err := NewRetainedSlashCollateralState(
		crypto.HashStr("matured-claim-genesis"),
		crypto.HashStr("matured-claim-parent"),
		100, entry, utxos.TakeSnapshot(),
	)
	if err != nil || state.RetainedNAPR() != MinStakeNAPR {
		t.Fatalf("matured claim was not included in backed accounting: state=%+v err=%v", state, err)
	}
	entry.MaturedUnbondingQueue[0].Amount++
	if state, err := NewRetainedSlashCollateralState(
		crypto.HashStr("matured-claim-genesis"),
		crypto.HashStr("matured-claim-parent"),
		100, entry, utxos.TakeSnapshot(),
	); err == nil || state != nil {
		t.Fatal("matured claim exceeding retained backing was accepted")
	}
}

func TestRetainedSlashCollateralOwnsItsPinnedSnapshotsAndRestores(t *testing.T) {
	registry, utxos, public := retainedSlashCollateralFixture(t)
	registrySnapshot, utxoSnapshot := registry.TakeSnapshot(), utxos.TakeSnapshot()
	entry := registrySnapshot.Validators[public.Hex()]
	genesis, parent := crypto.HashStr("genesis"), crypto.HashStr("parent")
	state, err := NewRetainedSlashCollateralState(genesis, parent, 100, entry, utxoSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	lots := state.CollateralLots()
	if len(lots) != 1 || lots[0] != entry.CollateralLots[0] {
		t.Fatalf("pinned collateral lots = %+v, want %+v", lots, entry.CollateralLots)
	}
	lots[0].Amount++
	if got := state.CollateralLots()[0]; got != entry.CollateralLots[0] {
		t.Fatal("caller mutation changed the pinned collateral lots")
	}
	registryRaw, err := json.Marshal(registrySnapshot)
	if err != nil {
		t.Fatal(err)
	}
	utxoRaw, err := json.Marshal(utxoSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	var restoredRegistry RegistrySnapshot
	var restoredUTXOs UTXOSnapshot
	if err := json.Unmarshal(registryRaw, &restoredRegistry); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(utxoRaw, &restoredUTXOs); err != nil {
		t.Fatal(err)
	}
	again, err := NewRetainedSlashCollateralState(genesis, parent, 100, restoredRegistry.Validators[public.Hex()], restoredUTXOs)
	if err != nil || !reflect.DeepEqual(state, again) {
		t.Fatalf("serialized collateral state changed after restore: %v", err)
	}
	entry.PubKey[0] ^= 1
	entry.CollateralLots[0].DepositHeight = 99
	utxoSnapshot.StakedUTXOs[0].AmountCommit[0] ^= 1
	if err := state.ValidateRetainedCollateral(parent, 100, public, 2); err != nil {
		t.Fatalf("immutable view followed caller snapshot mutation: %v", err)
	}
	for _, args := range []struct {
		parent  crypto.Hash32
		height  uint64
		pub     crypto.ValidatorPubKey
		offense uint64
	}{
		{crypto.HashStr("another-parent"), 100, public, 2},
		{parent, 101, public, 2},
		{parent, 100, make(crypto.ValidatorPubKey, 32), 2},
		{parent, 100, public, 0},
		{parent, 100, public, 1}, // Deposit only happened later, at height 2.
		{parent, 100, public, 101},
	} {
		if err := state.ValidateRetainedCollateral(args.parent, args.height, args.pub, args.offense); err == nil {
			t.Fatal("different parent, owner, or deposit era authorized evidence")
		}
	}
}

func TestRetainedSlashCollateralRejectsMissingAndInconsistentBacking(t *testing.T) {
	registry, utxos, public := retainedSlashCollateralFixture(t)
	tests := []struct {
		name   string
		change func(*ValidatorEntry, *UTXOSnapshot)
	}{
		{"legacy-index", func(e *ValidatorEntry, _ *UTXOSnapshot) { e.StakeDepositIndexComplete = false }},
		{"synthetic", func(e *ValidatorEntry, _ *UTXOSnapshot) { e.Seeded = true }},
		{"missing-lots", func(e *ValidatorEntry, _ *UTXOSnapshot) { e.CollateralLots = nil }},
		{"duplicate-lot", func(e *ValidatorEntry, _ *UTXOSnapshot) {
			e.CollateralLots = append(e.CollateralLots, e.CollateralLots[0])
		}},
		{"future-deposit", func(e *ValidatorEntry, _ *UTXOSnapshot) { e.CollateralLots[0].DepositHeight = 101 }},
		{"wrong-opening", func(e *ValidatorEntry, _ *UTXOSnapshot) { e.CollateralLots[0].Blind[0] ^= 1 }},
		{"unknown-status", func(e *ValidatorEntry, _ *UTXOSnapshot) { e.Status = 255 }},
		{"overstated-stake", func(e *ValidatorEntry, _ *UTXOSnapshot) { e.StakeNAPR++ }},
		{"overstated-queue", func(e *ValidatorEntry, _ *UTXOSnapshot) { e.UnbondingQueue = []UnbondingEntry{{Amount: 1}} }},
		{"overstated-matured-queue", func(e *ValidatorEntry, _ *UTXOSnapshot) {
			e.MaturedUnbondingQueue = []UnbondingEntry{{Amount: 1}}
		}},
		{"queue-overflow", func(e *ValidatorEntry, _ *UTXOSnapshot) {
			e.UnbondingQueue = []UnbondingEntry{{Amount: math.MaxUint64}}
		}},
		{"matured-queue-overflow", func(e *ValidatorEntry, _ *UTXOSnapshot) {
			e.MaturedUnbondingQueue = []UnbondingEntry{{Amount: math.MaxUint64}}
		}},
		{"missing-staked-output", func(_ *ValidatorEntry, s *UTXOSnapshot) { s.StakedUTXOs = nil }},
		{"duplicate-staked-output", func(_ *ValidatorEntry, s *UTXOSnapshot) { s.StakedUTXOs = append(s.StakedUTXOs, s.StakedUTXOs[0]) }},
		{"active-collision", func(_ *ValidatorEntry, s *UTXOSnapshot) { s.ActiveUTXOs = append(s.ActiveUTXOs, s.StakedUTXOs[0]) }},
		{"spent-collision", func(_ *ValidatorEntry, s *UTXOSnapshot) { s.SpentDecoys = append(s.SpentDecoys, s.StakedUTXOs[0]) }},
		{"active-public-key-collision", func(_ *ValidatorEntry, s *UTXOSnapshot) {
			copy := *s.StakedUTXOs[0]
			copy.TxHash = crypto.HashStr("other-active-outpoint")
			s.ActiveUTXOs = append(s.ActiveUTXOs, &copy)
		}},
		{"spent-public-key-collision", func(_ *ValidatorEntry, s *UTXOSnapshot) {
			copy := *s.StakedUTXOs[0]
			copy.TxHash = crypto.HashStr("other-spent-outpoint")
			s.SpentDecoys = append(s.SpentDecoys, &copy)
		}},
		{"staked-public-key-collision", func(_ *ValidatorEntry, s *UTXOSnapshot) {
			copy := *s.StakedUTXOs[0]
			copy.TxHash = crypto.HashStr("other-staked-outpoint")
			s.StakedUTXOs = append(s.StakedUTXOs, &copy)
		}},
		{"different-protocol-lock", func(_ *ValidatorEntry, s *UTXOSnapshot) { s.StakedUTXOs[0].ProtocolLocked = true }},
		{"future-source", func(_ *ValidatorEntry, s *UTXOSnapshot) { s.StakedUTXOs[0].BlockHeight = 3 }},
		{"missing-output-key", func(_ *ValidatorEntry, s *UTXOSnapshot) { s.StakedUTXOs[0].OneTimePub = crypto.Point32{} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry, snapshot := registry.TakeSnapshot().Validators[public.Hex()], utxos.TakeSnapshot()
			tt.change(entry, &snapshot)
			state, err := NewRetainedSlashCollateralState(crypto.HashStr("genesis"), crypto.HashStr("parent"), 100, entry, snapshot)
			if err == nil || state != nil {
				t.Fatal("inconsistent collateral returned a partial authorization")
			}
		})
	}
}

func TestSlashBlockProofUsesFundedRetainedCollateralAndRefusesReleasedOrStaleView(t *testing.T) {
	private, proof, context := slashBlockFixture(t)
	registry, utxos, public := retainedSlashCollateralFixture(t, private)
	entry := registry.TakeSnapshot().Validators[public.Hex()]
	entry.Status = ValidatorExited // Nominal exit does not actually return the UTXO.
	before := utxos.TakeSnapshot()
	state, err := NewRetainedSlashCollateralState(context.Genesis, context.InclusionParentHash,
		context.InclusionHeight-1, entry, before)
	if err != nil {
		t.Fatal(err)
	}
	context.ValidateRetainedCollateral = state.ValidateRetainedCollateral
	verified, err := VerifySlashBlockProof(proof, context)
	if err != nil || verified.InclusionParentHash() != context.InclusionParentHash {
		t.Fatalf("funded collateral did not authenticate the pinned retention context: %v", err)
	}
	preview, err := state.PreviewSlash(verified)
	basePenalty := ValidatorDoubleBlockBasePenaltyNAPR(MinStakeNAPR)
	if err != nil || preview.ExposureNAPR != MinStakeNAPR || preview.BurnNAPR != basePenalty ||
		preview.RemainingNAPR != MinStakeNAPR-basePenalty || preview.EventID != verified.EventID() ||
		preview.ParentHash != context.InclusionParentHash || preview.InclusionHeight != context.InclusionHeight {
		t.Fatalf("wrong evidence-bound calculation of retained collateral and burn: %+v %v", preview, err)
	}
	exposure, cuts, err := state.PlanPenaltyAtOffense(100, basePenalty)
	if err != nil || exposure != MinStakeNAPR || len(cuts) != 1 ||
		cuts[0].Source != (UTXOKey{TxHash: entry.CollateralLots[0].TxHash, OutputIndex: entry.CollateralLots[0].OutputIndex}) ||
		cuts[0].BurnNAPR != basePenalty || cuts[0].RemainingNAPR != MinStakeNAPR-basePenalty {
		t.Fatalf("wrong exact-outpoint penalty plan: exposure=%d cuts=%+v err=%v", exposure, cuts, err)
	}
	if _, _, err := state.PlanPenaltyAtOffense(100, MinStakeNAPR+1); err == nil {
		t.Fatal("penalty greater than retained collateral was planned")
	}
	if !reflect.DeepEqual(before, utxos.TakeSnapshot()) {
		t.Fatal("accounting preview modified actual collateral")
	}
	if result, err := state.PreviewSlash(VerifiedSlashBlockProof{}); err == nil || result != (RetainedStakeSlashPreview{}) {
		t.Fatal("unauthenticated proof generated a slash preview")
	}
	context.InclusionHeight = 1_000_101
	context.InclusionParentHash = crypto.HashStr("later-authenticated-parent")
	if result, err := VerifySlashBlockProof(proof, context); err == nil || result.EventID() != (crypto.Hash32{}) {
		t.Fatal("old collateral view authorized a different inclusion parent")
	}
	later, err := NewRetainedSlashCollateralState(context.Genesis, context.InclusionParentHash,
		context.InclusionHeight-1, entry, before)
	if err != nil {
		t.Fatal(err)
	}
	context.ValidateRetainedCollateral = later.ValidateRetainedCollateral
	afterPartition, err := VerifySlashBlockProof(proof, context)
	if err != nil {
		t.Fatalf("long partition hid evidence despite still-retained funded collateral: %v", err)
	}
	if result, err := state.PreviewSlash(afterPartition); err == nil || result != (RetainedStakeSlashPreview{}) {
		t.Fatal("current evidence used obsolete collateral for its monetary preview")
	}
	if result, err := later.PreviewSlash(verified); err == nil || result != (RetainedStakeSlashPreview{}) {
		t.Fatal("old evidence used current collateral for its monetary preview")
	}
	wrongChain := *later
	wrongChain.genesis = crypto.HashStr("another-genesis")
	if result, err := wrongChain.PreviewSlash(afterPartition); err == nil || result != (RetainedStakeSlashPreview{}) {
		t.Fatal("evidence from a different genesis produced a monetary preview")
	}
	lot := entry.CollateralLots[0]
	utxos.UnmarkStaked(lot.TxHash, lot.OutputIndex)
	_, unavailable := NewRetainedSlashCollateralState(context.Genesis, context.InclusionParentHash,
		context.InclusionHeight-1, entry, utxos.TakeSnapshot())
	if unavailable == nil {
		t.Fatal("backing no longer retained in the staking index")
	}
	// Fail closed if a current authenticated collateral view cannot be built;
	// never replace it with a previously valid view or a zero balance.
	context.ValidateRetainedCollateral = func(crypto.Hash32, uint64, crypto.ValidatorPubKey, uint64) error {
		return unavailable
	}
	if result, err := VerifySlashBlockProof(proof, context); err == nil || result.EventID() != (crypto.Hash32{}) {
		t.Fatal("unavailable current backing returned evidence authorization")
	}
}

func TestRetainedSlashPenaltyExcludesCollateralDepositedAfterOffense(t *testing.T) {
	private, _, _ := slashBlockFixture(t)
	registry, utxos, public := retainedSlashCollateralFixture(t, private)
	entry := registry.TakeSnapshot().Validators[public.Hex()]

	owner, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	const laterDepositHeight = 101
	mint, err := BuildMintTx(crypto.AddressFromKeys(crypto.MainnetByte, owner), MinStakeNAPR, laterDepositHeight)
	if err != nil {
		t.Fatal(err)
	}
	if err := utxos.ApplyBlock(&Block{
		Header: BlockHeader{Height: laterDepositHeight},
		Txs:    []Transaction{*mint},
	}); err != nil {
		t.Fatal(err)
	}
	blind, err := crypto.DeterministicMintBlindV2(owner.Spend.Public, MinStakeNAPR, laterDepositHeight)
	if err != nil {
		t.Fatal(err)
	}
	if err := utxos.MarkStaked(mint.Hash(), 0); err != nil {
		t.Fatal(err)
	}
	entry.CollateralLots = append(entry.CollateralLots, StakeCollateralLot{
		TxHash: mint.Hash(), Amount: MinStakeNAPR, Blind: blind, DepositHeight: laterDepositHeight,
	})
	entry.StakeNAPR += MinStakeNAPR

	state, err := NewRetainedSlashCollateralState(
		crypto.HashStr("post-offense-genesis"),
		crypto.HashStr("post-offense-parent"),
		200,
		entry,
		utxos.TakeSnapshot(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := state.RetainedNAPR(), 2*MinStakeNAPR; got != want {
		t.Fatalf("current retained collateral = %d, want %d", got, want)
	}
	exposure, err := state.OffenseRetainedNAPR(100)
	if err != nil || exposure != MinStakeNAPR {
		t.Fatalf("offense-era exposure = %d, want %d: %v", exposure, MinStakeNAPR, err)
	}
	penalty := ValidatorDoubleBlockBasePenaltyNAPR(exposure)
	plannedExposure, cuts, err := state.PlanPenaltyAtOffense(100, penalty)
	if err != nil || plannedExposure != exposure || len(cuts) != 1 ||
		cuts[0].Source != (UTXOKey{
			TxHash: entry.CollateralLots[0].TxHash, OutputIndex: entry.CollateralLots[0].OutputIndex,
		}) {
		t.Fatalf("post-offense deposit entered penalty plan: exposure=%d cuts=%+v err=%v",
			plannedExposure, cuts, err)
	}
}

package core

import (
	"bytes"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestValidatorInactivityScoreAndPenalty(t *testing.T) {
	score := uint64(0)
	for range 5 {
		score = UpdateValidatorInactivityScore(score, false)
	}
	if score != 20 {
		t.Fatalf("score after five missed epochs = %d, want 20", score)
	}
	if got := ValidatorInactivityPenaltyNAPR(1<<40, score); got != (1<<40)*20/ValidatorInactivityScoreCap {
		t.Fatalf("inactivity penalty = %d, want %d", got, (1<<40)*20/ValidatorInactivityScoreCap)
	}
	if got := UpdateValidatorInactivityScore(score, true); got != 19 {
		t.Fatalf("score after participation = %d, want 19", got)
	}
	if got := ValidatorInactivityPenaltyNAPR(1_000, ValidatorInactivityScoreCap); got != 1_000 {
		t.Fatalf("capped inactivity penalty = %d, want collateral 1000", got)
	}
	if got := ValidatorInactivityScoreCap; UpdateValidatorInactivityScore(got, false) != got {
		t.Fatal("inactivity score exceeded its cap")
	}
}

func TestValidatorDoubleBlockSlashAndCorrelationBoundaries(t *testing.T) {
	const stake uint64 = 4096 * 1_000_000
	base := ValidatorDoubleBlockBasePenaltyNAPR(stake)
	if base != stake/4096 {
		t.Fatalf("base slash = %d, want %d", base, stake/4096)
	}
	if got := ValidatorCorrelationPenaltyNAPR(stake, 0, stake); got != 0 {
		t.Fatalf("zero slashed balance correlation = %d, want zero", got)
	}
	if got := ValidatorCorrelationPenaltyNAPR(stake, stake/3+1, stake); got != stake {
		t.Fatalf("one-third slashed share correlation = %d, want full stake", got)
	}
	if got := ValidatorCorrelationPenaltyNAPR(stake, stake, 0); got != 0 {
		t.Fatalf("zero active balance correlation = %d, want zero", got)
	}
	if got := ValidatorTotalSlashBurnNAPR(stake, base, stake-base); got != stake {
		t.Fatalf("total slash cap = %d, want %d", got, stake)
	}
	if got := ValidatorTotalSlashBurnNAPR(stake, base, stake); got != stake {
		t.Fatalf("over-cap slash = %d, want %d", got, stake)
	}
}

func TestValidatorPenaltyArithmeticHandlesUint64Extremes(t *testing.T) {
	if got := ValidatorInactivityPenaltyNAPR(^uint64(0), ValidatorInactivityScoreCap-1); got > ^uint64(0) {
		t.Fatalf("inactivity penalty overflowed: %d", got)
	}
	if got := ValidatorCorrelationPenaltyNAPR(^uint64(0), ^uint64(0), 1); got != ^uint64(0) {
		t.Fatalf("correlation overflow did not cap at stake: %d", got)
	}
	if got := ValidatorTotalSlashBurnNAPR(^uint64(0), 1, ^uint64(0)-1); got != ^uint64(0) {
		t.Fatalf("total slash overflow did not cap at stake: %d", got)
	}
}

func TestCanonicalParticipationAppliesInactivityOnlyAfterFinalityGracePeriod(t *testing.T) {
	var validators []crypto.ValidatorPubKey
	for range 3 {
		_, pub, err := crypto.GenerateValidatorKey()
		if err != nil {
			t.Fatal(err)
		}
		validators = append(validators, pub)
	}
	sortValidatorKeys(validators)

	registry := NewValidatorRegistry()
	registry.InitFromGenesis(validators, MinStakeNAPR*10)
	genesis := crypto.HashBytes([]byte("validator-inactivity-test-genesis"))
	utxos := NewUTXOSet()
	registry.SetUTXOSet(utxos)
	if err := registry.ConfigureStakeWithdrawalV2(genesis, EpochLength); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureStakeCollateralMigrationV1(genesis, EpochLength); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureValidatorPenaltyV2Genesis(genesis); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureValidatorPenaltyV2(EpochLength); err != nil {
		t.Fatal(err)
	}
	const inactivityExposure = uint64(1_700_000_000)
	setupInactivityCollateralForTest(t, registry, utxos, validators[2], inactivityExposure, genesis)
	registry.mu.Lock()
	registry.validators[validators[2].Hex()].StakeNAPR = 1_020_000_000
	registry.validators[validators[2].Hex()].Status = ValidatorUnbonding
	registry.validators[validators[2].Hex()].UnbondingQueue = []UnbondingEntry{
		{Amount: 680_000_000, EndBlock: 10_000},
	}
	registry.mu.Unlock()
	initialRegistry := registry.TakeSnapshot()
	initialUTXOs := utxos.TakeSnapshot()
	committee := append([]crypto.ValidatorPubKey(nil), validators...)

	var graceBoundaryRollback func()
	var graceBoundaryTx Transaction
	for blockHeight := EpochLength; blockHeight <= 5*EpochLength; blockHeight++ {
		voters := 2
		if blockHeight == EpochLength {
			voters = len(validators) // finalized parent at height 99 starts the exact grace window
		}
		tx := participationTxForTest(t, validators, committee, blockHeight, voters)
		if err := registry.ValidateBlockStakeTxs([]Transaction{tx}, blockHeight); err != nil {
			t.Fatalf("validate height %d: %v", blockHeight, err)
		}
		rollback, err := registry.ApplyBlockStakeTxs([]Transaction{tx}, blockHeight)
		if err != nil {
			t.Fatalf("apply height %d: %v", blockHeight, err)
		}
		if blockHeight == 5*EpochLength {
			graceBoundaryRollback, graceBoundaryTx = rollback, tx
		}
	}
	if score := registryInactivityScore(t, registry, validators[2]); score != 0 {
		t.Fatalf("score at exactly four epochs without finality = %d, want 0", score)
	}
	graceBoundaryRollback()
	if score := registryInactivityScore(t, registry, validators[2]); score != 0 {
		t.Fatalf("rollback left score %d, want 0", score)
	}
	if _, err := registry.ApplyBlockStakeTxs([]Transaction{graceBoundaryTx}, 5*EpochLength); err != nil {
		t.Fatalf("reapply epoch boundary: %v", err)
	}
	for blockHeight := 5*EpochLength + 1; blockHeight <= 6*EpochLength; blockHeight++ {
		applyParticipationForTest(t, registry, validators, committee, blockHeight, 2)
	}
	if score := registryInactivityScore(t, registry, validators[2]); score != ValidatorInactivityScoreBias {
		t.Fatalf("score after more than four epochs without finality = %d, want %d",
			score, ValidatorInactivityScoreBias)
	}
	penalized, _ := registry.GetEntry(validators[2])
	if penalized.LastInactivityPenaltyEpoch != 5 || penalized.InactivityPenaltyDueEpoch != 0 {
		t.Fatalf("inactivity debit epoch=%d due=%d, want settled epoch 5 and no outstanding debit",
			penalized.LastInactivityPenaltyEpoch, penalized.InactivityPenaltyDueEpoch)
	}
	if got, err := sumStakeCollateralLots(penalized.CollateralLots); err != nil {
		t.Fatal(err)
	} else if got >= inactivityExposure {
		t.Fatalf("inactivity penalty did not reduce retained collateral: %d", got)
	}
	if len(penalized.UnbondingQueue) != 1 || penalized.UnbondingQueue[0].Amount >= 680_000_000 {
		t.Fatal("inactivity debit did not include the pending withdrawal claim")
	}

	snapshot := registry.TakeSnapshot()
	reopened := NewValidatorRegistry()
	reopened.RestoreFromSnapshot(snapshot)
	reopenedUTXOs := NewUTXOSet()
	reopenedUTXOs.RestoreFromSnapshot(utxos.TakeSnapshot())
	reopened.SetUTXOSet(reopenedUTXOs)
	if err := reopened.ConfigureStakeWithdrawalV2(genesis, EpochLength); err != nil {
		t.Fatal(err)
	}
	if err := reopened.ConfigureStakeCollateralMigrationV1(genesis, EpochLength); err != nil {
		t.Fatal(err)
	}
	if err := reopened.ConfigureValidatorPenaltyV2(EpochLength); err != nil {
		t.Fatal(err)
	}
	if err := reopened.ConfigureValidatorPenaltyV2Genesis(genesis); err != nil {
		t.Fatal(err)
	}
	if score := registryInactivityScore(t, reopened, validators[2]); score != ValidatorInactivityScoreBias {
		t.Fatalf("snapshot restored score %d, want %d", score, ValidatorInactivityScoreBias)
	}

	replayed := NewValidatorRegistry()
	replayed.RestoreFromSnapshot(initialRegistry)
	replayedUTXOs := NewUTXOSet()
	replayedUTXOs.RestoreFromSnapshot(initialUTXOs)
	replayed.SetUTXOSet(replayedUTXOs)
	if err := replayed.ConfigureStakeWithdrawalV2(genesis, EpochLength); err != nil {
		t.Fatal(err)
	}
	if err := replayed.ConfigureStakeCollateralMigrationV1(genesis, EpochLength); err != nil {
		t.Fatal(err)
	}
	if err := replayed.ConfigureValidatorPenaltyV2(EpochLength); err != nil {
		t.Fatal(err)
	}
	if err := replayed.ConfigureValidatorPenaltyV2Genesis(genesis); err != nil {
		t.Fatal(err)
	}
	for blockHeight := EpochLength; blockHeight <= 6*EpochLength; blockHeight++ {
		voters := 2
		if blockHeight == EpochLength {
			voters = len(validators)
		}
		receipt := participationTxForTest(t, validators, committee, blockHeight, voters)
		txs := []Transaction{receipt}
		penalties, err := replayed.BuildValidatorInactivitySettlementTxsAfterReceipt(receipt, blockHeight)
		if err != nil {
			t.Fatalf("build replay inactivity settlement at %d: %v", blockHeight, err)
		}
		txs = append(txs, penalties...)
		block := &Block{Header: BlockHeader{Height: blockHeight}, Txs: txs}
		if err := replayedUTXOs.ApplyBlock(block); err != nil {
			t.Fatalf("apply replay UTXOs at %d: %v", blockHeight, err)
		}
		if err := replayed.ReplayBlockStakeTxs(txs, blockHeight); err != nil {
			t.Fatalf("replay height %d: %v", blockHeight, err)
		}
	}
	if score := registryInactivityScore(t, replayed, validators[2]); score != ValidatorInactivityScoreBias {
		t.Fatalf("replayed score %d, want %d", score, ValidatorInactivityScoreBias)
	}

	for blockHeight := 6*EpochLength + 1; blockHeight <= 7*EpochLength; blockHeight++ {
		applyParticipationForTest(t, registry, validators, committee, blockHeight, 3)
	}
	if score := registryInactivityScore(t, registry, validators[2]); score != ValidatorInactivityScoreBias-1 {
		t.Fatalf("recovered validator score = %d, want %d", score, ValidatorInactivityScoreBias-1)
	}
}

func applyParticipationForTest(
	t *testing.T,
	registry *ValidatorRegistry,
	validators, committee []crypto.ValidatorPubKey,
	blockHeight uint64,
	voterCount int,
) {
	t.Helper()
	receipt := participationTxForTest(t, validators, committee, blockHeight, voterCount)
	txs := []Transaction{receipt}
	penalties, err := registry.BuildValidatorInactivitySettlementTxsAfterReceipt(receipt, blockHeight)
	if err != nil {
		t.Fatalf("build inactivity settlement at %d: %v", blockHeight, err)
	}
	txs = append(txs, penalties...)
	if len(penalties) > 0 {
		if err := registry.ValidateBlockStakeTxs([]Transaction{receipt}, blockHeight); err == nil {
			t.Fatal("block omitted a required inactivity settlement")
		}
	}
	if err := registry.ValidateBlockStakeTxs(txs, blockHeight); err != nil {
		t.Fatalf("validate height %d: %v", blockHeight, err)
	}
	if len(penalties) > 0 {
		if err := NewTxVerifier(registry.utxos).VerifyBlockWithValidatedSystemPenalties(
			&Block{Header: BlockHeader{Height: blockHeight}, Txs: txs},
		); err != nil {
			t.Fatalf("verify inactivity amount proofs at %d: %v", blockHeight, err)
		}
		mutated := append([]Transaction(nil), txs...)
		mutated[len(mutated)-1].Outputs = append([]Output(nil), mutated[len(mutated)-1].Outputs...)
		mutated[len(mutated)-1].Outputs[0].AmountCommit[0] ^= 1
		if err := registry.ValidateBlockStakeTxs(mutated, blockHeight); err == nil {
			t.Fatal("inactivity settlement with a mutated remainder commitment was accepted")
		}
	}
	block := &Block{Header: BlockHeader{Height: blockHeight}, Txs: txs}
	if err := registry.utxos.ApplyBlock(block); err != nil {
		t.Fatalf("apply UTXOs height %d: %v", blockHeight, err)
	}
	var rollback func()
	if len(penalties) > 0 {
		type result struct {
			rollback func()
			err      error
		}
		results := make(chan result, 2)
		for range 2 {
			go func() {
				rollback, err := registry.ApplyBlockStakeTxs(txs, blockHeight)
				results <- result{rollback: rollback, err: err}
			}()
		}
		succeeded := 0
		for range 2 {
			outcome := <-results
			if outcome.err == nil {
				succeeded++
				rollback = outcome.rollback
			}
		}
		if succeeded != 1 {
			t.Fatalf("concurrent inactivity settlements succeeded %d times, want exactly once", succeeded)
		}
		if err := registry.utxos.RollbackBlock(block); err != nil {
			t.Fatalf("rollback inactivity UTXOs at %d: %v", blockHeight, err)
		}
		rollback()
		if err := registry.ValidateBlockStakeTxs(txs, blockHeight); err != nil {
			t.Fatalf("inactivity settlement was not valid after rollback: %v", err)
		}
		if err := registry.utxos.ApplyBlock(block); err != nil {
			t.Fatalf("reapply inactivity UTXOs at %d: %v", blockHeight, err)
		}
		if _, err := registry.ApplyBlockStakeTxs(txs, blockHeight); err != nil {
			t.Fatalf("reapply inactivity settlement at %d: %v", blockHeight, err)
		}
		if err := registry.ValidateBlockStakeTxs(txs, blockHeight); err == nil {
			t.Fatal("completed inactivity settlement replay was accepted")
		}
	} else if _, err := registry.ApplyBlockStakeTxs(txs, blockHeight); err != nil {
		t.Fatalf("apply height %d: %v", blockHeight, err)
	}
}

func setupInactivityCollateralForTest(
	t *testing.T,
	registry *ValidatorRegistry,
	utxos *UTXOSet,
	validator crypto.ValidatorPubKey,
	amount uint64,
	genesis crypto.Hash32,
) {
	t.Helper()
	const lotCount = 17
	if amount < lotCount {
		t.Fatal("test collateral amount must cover all lots")
	}
	lots := make([]StakeCollateralLot, 0, lotCount)
	perLot, remainder := amount/lotCount, amount%lotCount
	for i := range lotCount {
		lotAmount := perLot
		if uint64(i) < remainder {
			lotAmount++
		}
		owner, err := crypto.GenerateWalletKeys()
		if err != nil {
			t.Fatal(err)
		}
		stealth, err := crypto.CreateStealthOutput(owner.Spend.Public, owner.View.Public)
		if err != nil {
			t.Fatal(err)
		}
		blind, err := crypto.NewBlindFactor()
		if err != nil {
			t.Fatal(err)
		}
		commitment, err := crypto.Commit(lotAmount, blind)
		if err != nil {
			t.Fatal(err)
		}
		sourceHash := crypto.HashBytes([]byte("validator-inactivity-source"), []byte{byte(i)})
		utxos.Add(&UTXO{
			TxHash: sourceHash, OutputIndex: 0, OneTimePub: stealth.OneTimePub,
			TxPubKey: stealth.TxPubKey, AmountCommit: commitment, BlockHeight: 90,
		})
		if err := utxos.MarkStaked(sourceHash, 0); err != nil {
			t.Fatal(err)
		}
		auth := StakeCollateralMigrationAuthorizationV2{
			Genesis: genesis, PubKey: append(crypto.ValidatorPubKey(nil), validator...),
			Generation: 1, Nonce: uint64(i + 1), ExpiryHeight: 10_000,
		}
		migrationLot := StakeCollateralMigrationLotV1{
			TxHash: sourceHash, Amount: lotAmount, OutputIndex: 0, Blind: blind,
		}
		recoveryPub, err := StakeCollateralRecoveryPublicV2(stealth.OneTimePub, auth, migrationLot)
		if err != nil {
			t.Fatal(err)
		}
		sourcePriv, err := crypto.AddScalars(owner.Spend.Private, stealth.HsScalar)
		if err != nil {
			t.Fatal(err)
		}
		ownerImage, ownerProof, err := crypto.ProveKeyImage(
			sourcePriv, stealth.OneTimePub, StakeCollateralMigrationOwnerContextV2(auth, migrationLot),
		)
		if err != nil {
			t.Fatal(err)
		}
		lots = append(lots, StakeCollateralLot{
			TxHash: sourceHash, OutputIndex: 0, Amount: lotAmount, Blind: blind,
			DepositHeight: 90, MigrationVersion: 2, RecoveryOneTimePub: recoveryPub,
			OwnerKeyImage: ownerImage, OwnerProof: ownerProof, MigrationHeight: 95,
		})
		if _, err := utxos.markCollateralKeyImage(ownerImage); err != nil {
			t.Fatal(err)
		}
	}
	registry.mu.Lock()
	entry := registry.validators[validator.Hex()]
	entry.Seeded = false
	entry.StakeNAPR = amount
	entry.StakeDepositIndexComplete = true
	entry.StakeGeneration = 1
	entry.CollateralLots = lots
	registry.mu.Unlock()
}

func participationTxForTest(
	t *testing.T,
	validators, committee []crypto.ValidatorPubKey,
	blockHeight uint64,
	voterCount int,
) Transaction {
	t.Helper()
	receipt := FinalityParticipationReceipt{
		Height: blockHeight - 1, BlockHash: crypto.HashBytes([]byte{byte(blockHeight)}),
		ThresholdPPM: 667_000, Finalized: voterCount == len(validators), Committee: committee,
	}
	for i := 0; i < voterCount; i++ {
		receipt.Votes = append(receipt.Votes, FinalityParticipationVote{
			Validator: validators[i], VoteVersion: crypto.FinalityVoteVersionHeightBound,
			Signature: bytes.Repeat([]byte{byte(i + 1)}, 64),
		})
	}
	tx, err := FinalityParticipationTx(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func registryInactivityScore(t *testing.T, registry *ValidatorRegistry, pub crypto.ValidatorPubKey) uint64 {
	t.Helper()
	entry, ok := registry.GetEntry(pub)
	if !ok {
		t.Fatal("validator entry missing")
	}
	return entry.InactivityScore
}

func TestUnmigratedCollateralCannotStallInactivitySettlement(t *testing.T) {
	_, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, entry := range map[string]*ValidatorEntry{
		"seeded": {PubKey: pub, Seeded: true},
		"unmigrated lot": {PubKey: pub, StakeDepositIndexComplete: true,
			CollateralLots: []StakeCollateralLot{{TxHash: crypto.HashStr("lot"), Amount: MinStakeNAPR}}},
		"over batch limit": {PubKey: pub, StakeDepositIndexComplete: true,
			CollateralLots: make([]StakeCollateralLot, MaxValidatorInactivitySettlementBatches*MaxSlashSettlementBatchLots+1)},
	} {
		entry.Status, entry.StakeNAPR = ValidatorActive, MinStakeNAPR
		entry.InactivityScore, entry.InactivityScoreEpoch, entry.InactivityPenaltyDueEpoch = 4, 5, 5
		registry := NewValidatorRegistry()
		registry.RestoreFromSnapshot(RegistrySnapshot{Validators: map[string]*ValidatorEntry{pub.Hex(): entry}})
		registry.SetUTXOSet(NewUTXOSet())
		for _, configure := range []func() error{
			func() error { return registry.ConfigureStakeWithdrawalV2(crypto.HashStr("genesis"), 1) },
			func() error {
				return registry.ConfigureStakeCollateralMigrationV1(crypto.HashStr("genesis"), EpochLength)
			},
			func() error { return registry.ConfigureValidatorPenaltyV2Genesis(crypto.HashStr("genesis")) },
			func() error { return registry.ConfigureValidatorPenaltyV2(EpochLength) },
		} {
			if err := configure(); err != nil {
				t.Fatal(err)
			}
		}
		txs, err := registry.BuildValidatorInactivitySettlementTxs(6 * EpochLength)
		if err != nil || len(txs) != 0 {
			t.Fatalf("%s: txs=%d err=%v", name, len(txs), err)
		}
		snapshot := registry.TakeSnapshot()
		if err := completeZeroOrRequireInactivitySettlement(
			snapshot.Validators, nil, crypto.HashStr("genesis"),
		); err != nil || snapshot.Validators[pub.Hex()].InactivityPenaltyDueEpoch != 0 {
			t.Fatalf("%s: due epoch left open: %v", name, err)
		}
	}
}

package core

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func v2SlashPayloadForTest(t *testing.T, stage byte) StakeSlashSettlementPayloadV2 {
	t.Helper()
	_, proof, context := slashBlockFixture(t)
	eventID, err := SlashBlockEventID(context.Genesis, proof.First.Height, proof.First.ValidatorPub)
	if err != nil {
		t.Fatal(err)
	}
	payload := StakeSlashSettlementPayloadV2{
		Stage: stage, Genesis: context.Genesis, EventID: eventID,
		OffenseHeight: proof.First.Height,
		ValidatorPub:  append(crypto.ValidatorPubKey(nil), proof.First.ValidatorPub...),
		SlashProof:    proof, BatchIndex: 0, BatchCount: 1,
		ExposureNAPR: 4096, TotalBurnNAPR: 1, BatchBurnNAPR: 1,
		BatchRemainingNAPR: 4095,
		SourceLots:         []UTXOKey{{TxHash: crypto.HashStr("v2-slash-source"), OutputIndex: 0}},
	}
	if stage == StakeSlashPenaltyStageCorrelation {
		payload.CorrelationWindowStartHeight = 100
		payload.CorrelationWindowEndHeight = 200
		payload.TotalSlashedNAPR = 4096
		payload.TotalActiveNAPR = 4096
		payload.CorrelationPenaltyNAPR = 1
	}
	return payload
}

func TestStakeSlashSettlementV2CodecAndVersionSeparation(t *testing.T) {
	for _, stage := range []byte{StakeSlashPenaltyStageBase, StakeSlashPenaltyStageCorrelation} {
		payload := v2SlashPayloadForTest(t, stage)
		raw, err := EncodeStakeSlashSettlementExtraV2(payload)
		if err != nil {
			t.Fatal(err)
		}
		if !IsStakeSlashSettlementExtraV2(raw) {
			t.Fatal("V2 payload has no V2 prefix")
		}
		decoded, err := DecodeStakeSlashSettlementExtraV2(raw)
		proofBytes, marshalErr := payload.SlashProof.MarshalBinary()
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		canonicalProof, decodeErr := DecodeSlashBlockProof(proofBytes)
		if decodeErr != nil {
			t.Fatal(decodeErr)
		}
		expected := payload
		expected.SlashProof = canonicalProof
		if err != nil || !reflect.DeepEqual(decoded, expected) {
			t.Fatalf("V2 round trip differs: decoded=%+v err=%v", decoded, err)
		}
		if _, err := DecodeStakeSlashSettlementExtraV1(raw); err == nil {
			t.Fatal("V1 decoder accepted V2 payload")
		}
		if _, err := EncodeStakeSlashSettlementExtraV2(StakeSlashSettlementPayloadV2{
			Stage: 255,
		}); err == nil {
			t.Fatal("invalid V2 penalty stage was encoded")
		}
	}

	base := v2SlashPayloadForTest(t, StakeSlashPenaltyStageBase)
	raw, err := EncodeStakeSlashSettlementExtraV2(base)
	if err != nil {
		t.Fatal(err)
	}
	tx := Transaction{Version: TxVersionStakeSlashSettlementV2, Extra: raw}
	if tx.IsCoinbase() {
		t.Fatal("V2 slash settlement was classified as coinbase")
	}
	if err := tx.Validate(); err != nil {
		t.Fatalf("structurally valid V2 settlement rejected: %v", err)
	}
	if err := ValidateTxVersionAtHeight(&tx, 99, 1, 1, 1, 2, 3, 4, 100); err == nil {
		t.Fatal("V2 settlement accepted before its activation height")
	}
	if err := ValidateTxVersionAtHeight(&tx, 100, 1, 1, 1, 2, 3, 4, 100); err != nil {
		t.Fatalf("V2 settlement rejected at its activation height: %v", err)
	}
	if err := NewValidatorRegistry().ValidateBlockStakeTxs([]Transaction{tx}, 100); err == nil {
		t.Fatal("V2 settlement was accepted without consensus execution")
	}
	if _, err := NewValidatorRegistry().ApplyBlockStakeTxs([]Transaction{tx}, 100); err == nil {
		t.Fatal("V2 settlement mutated the registry without consensus execution")
	}
	verifier := NewTxVerifier(nil)
	if err := verifier.VerifyTxAtHeight(&tx, 100); err == nil {
		t.Fatal("generic transaction verifier admitted a consensus-only V2 settlement")
	}
	if err := verifier.VerifyBlock(&Block{Header: BlockHeader{Height: 100}, Txs: []Transaction{tx}}); err == nil {
		t.Fatal("generic block verifier admitted V2 settlement without registry validation")
	}
	if bytes.Equal(raw[:4], []byte(stakeSlashSettlementMagicV1)) {
		t.Fatal("V2 payload reused the V1 wire magic")
	}
}

func TestStakeSlashSettlementV2RejectsNonCanonicalEnvelope(t *testing.T) {
	payload := v2SlashPayloadForTest(t, StakeSlashPenaltyStageBase)
	raw, err := EncodeStakeSlashSettlementExtraV2(payload)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Transaction){
		"input": func(tx *Transaction) { tx.Inputs = []RingInput{{}} },
		"fee":   func(tx *Transaction) { tx.Fee = 1 },
		"proof": func(tx *Transaction) { tx.RangeProofs = []*crypto.RangeProof{{}} },
		"trailing": func(tx *Transaction) {
			tx.Extra = append(tx.Extra, 0)
		},
	} {
		t.Run(name, func(t *testing.T) {
			tx := Transaction{Version: TxVersionStakeSlashSettlementV2, Extra: append([]byte(nil), raw...)}
			mutate(&tx)
			if err := tx.Validate(); err == nil {
				t.Fatal("non-canonical V2 transaction envelope was accepted")
			}
		})
	}
}

func TestReplaceStakedCollateralBatchIsAtomicAndReversible(t *testing.T) {
	set := NewUTXOSet()
	source := &UTXO{
		TxHash: crypto.HashStr("v2-replace-source"), OutputIndex: 0,
		OneTimePub: crypto.Point32{1},
	}
	replacement := &UTXO{
		TxHash: crypto.HashStr("v2-replace-output"), OutputIndex: 0,
		OneTimePub: crypto.Point32{2},
	}
	set.Add(source)
	set.Add(replacement)
	if err := set.MarkStaked(source.TxHash, source.OutputIndex); err != nil {
		t.Fatal(err)
	}
	sourceKey := UTXOKey{TxHash: source.TxHash, OutputIndex: source.OutputIndex}
	replacementKey := UTXOKey{TxHash: replacement.TxHash, OutputIndex: replacement.OutputIndex}

	if _, err := set.ReplaceStakedCollateralBatch(
		[]UTXOKey{sourceKey},
		[]UTXOKey{replacementKey, {TxHash: crypto.HashStr("missing-v2-output")}},
	); err == nil {
		t.Fatal("batch with missing replacement unexpectedly succeeded")
	}
	if set.GetStaked(source.TxHash, source.OutputIndex) == nil ||
		set.Get(replacement.TxHash, replacement.OutputIndex) == nil {
		t.Fatal("failed preflight partially changed the UTXO sets")
	}

	consumed, err := set.ReplaceStakedCollateralBatch(
		[]UTXOKey{sourceKey}, []UTXOKey{replacementKey},
	)
	if err != nil || len(consumed) != 1 {
		t.Fatalf("replace batch: consumed=%d err=%v", len(consumed), err)
	}
	if set.GetStaked(source.TxHash, source.OutputIndex) != nil ||
		set.GetStaked(replacement.TxHash, replacement.OutputIndex) == nil {
		t.Fatal("batch did not atomically move source to replacement")
	}

	set.UnmarkStaked(replacement.TxHash, replacement.OutputIndex)
	set.RestoreStakedFromSlash(consumed[0])
	if set.GetStaked(source.TxHash, source.OutputIndex) == nil ||
		set.Get(replacement.TxHash, replacement.OutputIndex) == nil {
		t.Fatal("rollback did not restore the source and replacement state")
	}
}

func TestRollbackBlockRemovesOutputsAlreadyMovedToStakedSet(t *testing.T) {
	set := NewUTXOSet()
	tx := Transaction{
		Version: TxVersionBase,
		Outputs: []Output{{OneTimePub: crypto.Point32{9}}},
	}
	block := &Block{Header: BlockHeader{Height: 77}, Txs: []Transaction{tx}}
	if err := set.ApplyBlock(block); err != nil {
		t.Fatal(err)
	}
	txHash := tx.Hash()
	if err := set.MarkStaked(txHash, 0); err != nil {
		t.Fatal(err)
	}
	if err := set.RollbackBlock(block); err != nil {
		t.Fatal(err)
	}
	if set.Get(txHash, 0) != nil || set.GetStaked(txHash, 0) != nil {
		t.Fatal("rollback left a block-created output in an active or staked index")
	}
	set.UnmarkStaked(txHash, 0)
	if set.Get(txHash, 0) != nil {
		t.Fatal("late registry rollback resurrected a block-created output")
	}
}

func TestStakeSlashSettlementV2BaseApplyRollbackAndReplay(t *testing.T) {
	_, proof, context := slashBlockFixture(t)
	registry := NewValidatorRegistry()
	utxos := NewUTXOSet()
	registry.SetUTXOSet(utxos)
	if err := registry.ConfigureStakeWithdrawalV2(context.Genesis, 10); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureStakeCollateralMigrationV1(context.Genesis, 10); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureValidatorPenaltyV2Genesis(context.Genesis); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureValidatorPenaltyV2(100); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureStakeSlashSettlementV2(100); err != nil {
		t.Fatal(err)
	}
	registry.SetSlashProofVerifier(func(p SlashBlockProof, inclusionHeight uint64) (VerifiedSlashBlockProof, error) {
		local := context
		local.InclusionHeight = inclusionHeight
		return VerifySlashBlockProof(p, local)
	})

	owner, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	const lotCount = 17
	const lotAmount = uint64(4096)
	totalAmount := uint64(lotCount) * lotAmount
	auth := StakeCollateralMigrationAuthorizationV2{
		Genesis: context.Genesis, PubKey: append(crypto.ValidatorPubKey(nil), proof.First.ValidatorPub...),
		Generation: 1, Nonce: 1, ExpiryHeight: 200,
	}
	lots := make([]StakeCollateralLot, lotCount)
	sourceHashes := make([]crypto.Hash32, lotCount)
	for i := 0; i < lotCount; i++ {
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
		sourceHash := crypto.HashBytes([]byte("v2-base-settlement-source"), []byte{byte(i)})
		sourceHashes[i] = sourceHash
		utxos.Add(&UTXO{
			TxHash: sourceHash, OutputIndex: 0, OneTimePub: stealth.OneTimePub,
			TxPubKey: stealth.TxPubKey, AmountCommit: commitment, BlockHeight: 90,
		})
		if err := utxos.MarkStaked(sourceHash, 0); err != nil {
			t.Fatal(err)
		}
		sourcePriv, err := crypto.AddScalars(owner.Spend.Private, stealth.HsScalar)
		if err != nil {
			t.Fatal(err)
		}
		migrationLot := StakeCollateralMigrationLotV1{
			TxHash: sourceHash, Amount: lotAmount, OutputIndex: 0, Blind: blind,
		}
		recoveryPub, err := StakeCollateralRecoveryPublicV2(stealth.OneTimePub, auth, migrationLot)
		if err != nil {
			t.Fatal(err)
		}
		ownerImage, ownerProof, err := crypto.ProveKeyImage(
			sourcePriv, stealth.OneTimePub, StakeCollateralMigrationOwnerContextV2(auth, migrationLot),
		)
		if err != nil {
			t.Fatal(err)
		}
		lots[i] = StakeCollateralLot{
			TxHash: sourceHash, Amount: lotAmount, Blind: blind, OutputIndex: 0,
			DepositHeight: 90, MigrationVersion: 2, RecoveryOneTimePub: recoveryPub,
			OwnerKeyImage: ownerImage, OwnerProof: ownerProof, MigrationHeight: 95,
		}
		if _, err := utxos.markCollateralKeyImage(ownerImage); err != nil {
			t.Fatal(err)
		}
	}
	registry.mu.Lock()
	registry.validators[proof.First.ValidatorPub.Hex()] = &ValidatorEntry{
		PubKey:    append(crypto.ValidatorPubKey(nil), proof.First.ValidatorPub...),
		StakeNAPR: totalAmount, Status: ValidatorActive,
		StakeDepositIndexComplete: true, StakeGeneration: 1,
		CollateralLots: lots,
	}
	otherPriv, otherPub, err := crypto.GenerateValidatorKey()
	if err != nil {
		registry.mu.Unlock()
		t.Fatal(err)
	}
	_ = otherPriv
	registry.validators[otherPub.Hex()] = &ValidatorEntry{
		PubKey: otherPub, StakeNAPR: 1_000_000, Status: ValidatorActive,
		StakeDepositIndexComplete: true, StakeGeneration: 1,
	}
	registry.mu.Unlock()

	verified, err := registry.slashProofVerifier(proof, 101)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := registry.GetEntry(proof.First.ValidatorPub)
	if !ok {
		t.Fatal("validator entry missing")
	}
	retained, err := NewRetainedSlashCollateralState(
		context.Genesis, verified.InclusionParentHash(), 100, &entry, utxos.TakeSnapshot(),
	)
	if err != nil {
		t.Fatal(err)
	}
	txs, err := BuildStakeSlashBaseSettlementTxsV2(verified, retained, utxos)
	if err != nil {
		t.Fatal(err)
	}
	block := &Block{Header: BlockHeader{Height: 101, PrevHash: verified.InclusionParentHash()}, Txs: txs}
	if err := registry.ValidateBlockStakeTxs(txs, 101); err != nil {
		t.Fatalf("V2 dry run: %v", err)
	}
	if err := NewTxVerifier(utxos).VerifyBlockWithValidatedSlashV2(block); err != nil {
		t.Fatalf("verified V2 block failed cryptographic transaction checks: %v", err)
	}
	if err := utxos.ApplyBlock(block); err != nil {
		t.Fatalf("apply canonical output records: %v", err)
	}
	rollback, err := registry.ApplyBlockStakeTxs(txs, 101)
	if err != nil {
		t.Fatalf("apply V2 settlement: %v", err)
	}
	settled, _ := registry.GetEntry(proof.First.ValidatorPub)
	record, exists := registry.GetSlashedEvent(verified.EventID())
	if !exists || !record.BaseSettlementComplete || record.Completed ||
		settled.Status != ValidatorExited || settled.StakeNAPR != totalAmount-lotCount ||
		settled.PenaltyCollateralUnlockHeight != 101+ValidatorSlashingWithdrawalDelayEpochs*EpochLength {
		t.Fatalf("V2 base state mismatch: entry=%+v record=%+v", settled, record)
	}
	if len(txs) != 2 || len(settled.CollateralLots) != lotCount {
		t.Fatalf("multi-batch base settlement produced %d txs and %d lots", len(txs), len(settled.CollateralLots))
	}
	for _, sourceHash := range sourceHashes {
		if utxos.GetStaked(sourceHash, 0) != nil {
			t.Fatal("V2 settlement left an original source lot staked")
		}
	}
	for _, replacement := range settled.CollateralLots {
		if utxos.GetStaked(replacement.TxHash, replacement.OutputIndex) == nil {
			t.Fatal("V2 settlement exposed a remainder before its forced-exit hold")
		}
	}

	if err := utxos.RollbackBlock(block); err != nil {
		t.Fatal(err)
	}
	rollback()
	restored, _ := registry.GetEntry(proof.First.ValidatorPub)
	if restored.Status != ValidatorActive || restored.StakeNAPR != totalAmount ||
		len(restored.CollateralLots) != lotCount {
		t.Fatal("rollback did not restore source collateral and validator state")
	}
	for _, sourceHash := range sourceHashes {
		if utxos.GetStaked(sourceHash, 0) == nil {
			t.Fatal("rollback did not restore every source lot")
		}
	}

	if err := utxos.ApplyBlock(block); err != nil {
		t.Fatal(err)
	}
	if err := registry.ReplayBlockStakeTxs(txs, 101); err != nil {
		t.Fatalf("replay V2 settlement: %v", err)
	}
	replayed, _ := registry.GetEntry(proof.First.ValidatorPub)
	replayedRecord, exists := registry.GetSlashedEvent(verified.EventID())
	if !exists || !replayedRecord.BaseSettlementComplete || replayedRecord.Completed ||
		replayed.Status != ValidatorExited || len(replayed.CollateralLots) != lotCount {
		t.Fatal("restart replay did not reconstruct the pending, owner-recoverable base slash")
	}
	for _, sourceHash := range sourceHashes {
		if utxos.GetStaked(sourceHash, 0) != nil {
			t.Fatal("replay did not consume every source lot")
		}
	}

	baseRecord, _ := registry.GetSlashedEvent(verified.EventID())
	due := baseRecord.InclusionHeight + ValidatorSlashingCorrelationDelayEpochs*EpochLength
	correlationHeight := ((due + EpochLength - 1) / EpochLength) * EpochLength
	if _, err := registry.BuildStakeSlashCorrelationSettlementTxsV2(
		verified.EventID(), correlationHeight-EpochLength,
	); err == nil {
		t.Fatal("correlation settlement was buildable before the fixed delay")
	}
	correlationTxs, err := registry.BuildStakeSlashCorrelationSettlementTxsV2(
		verified.EventID(), correlationHeight,
	)
	if err != nil {
		t.Fatalf("build delayed correlation settlement: %v", err)
	}
	if len(correlationTxs) != 2 {
		t.Fatalf("17-lot correlation produced %d batches, want 2", len(correlationTxs))
	}
	badSnapshot := append([]Transaction(nil), correlationTxs...)
	badPayload, err := DecodeStakeSlashSettlementExtraV2(badSnapshot[0].Extra)
	if err != nil {
		t.Fatal(err)
	}
	badPayload.TotalSlashedNAPR++
	badSnapshot[0].Extra, err = EncodeStakeSlashSettlementExtraV2(badPayload)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.ValidateBlockStakeTxs(badSnapshot, correlationHeight); err == nil {
		t.Fatal("correlation settlement accepted a forged cohort total")
	}
	mixedBlock := append(append([]Transaction(nil), correlationTxs...), Transaction{Version: TxVersionStake})
	if err := registry.ValidateBlockStakeTxs(mixedBlock, correlationHeight); err == nil {
		t.Fatal("correlation settlement accepted a same-block stake transition")
	}
	correlationBlock := &Block{
		Header: BlockHeader{Height: correlationHeight, PrevHash: verified.InclusionParentHash()},
		Txs:    correlationTxs,
	}
	if err := registry.ValidateBlockStakeTxs(correlationTxs, correlationHeight); err != nil {
		t.Fatalf("validate delayed correlation: %v", err)
	}
	if err := NewTxVerifier(utxos).VerifyBlockWithValidatedSlashV2(correlationBlock); err != nil {
		t.Fatalf("verify delayed correlation transaction proofs: %v", err)
	}
	if err := utxos.ApplyBlock(correlationBlock); err != nil {
		t.Fatalf("apply correlation outputs: %v", err)
	}
	correlationRollback, err := registry.ApplyBlockStakeTxs(correlationTxs, correlationHeight)
	if err != nil {
		t.Fatalf("apply delayed correlation: %v", err)
	}
	correlated, _ := registry.GetEntry(proof.First.ValidatorPub)
	correlatedRecord, exists := registry.GetSlashedEvent(verified.EventID())
	expectedCorrelation := ValidatorTotalSlashBurnNAPR(
		totalAmount, lotCount,
		ValidatorCorrelationPenaltyNAPR(totalAmount, totalAmount, 1_000_000),
	) - lotCount
	if !exists || !correlatedRecord.Completed || !correlatedRecord.CorrelationComplete ||
		correlatedRecord.CorrelationPenaltyNAPR != expectedCorrelation ||
		correlatedRecord.TotalBurnNAPR != lotCount+expectedCorrelation ||
		correlated.StakeNAPR != totalAmount-lotCount-expectedCorrelation {
		t.Fatalf("correlation state mismatch: entry=%+v record=%+v", correlated, correlatedRecord)
	}
	snapshotBytes, err := json.Marshal(registry.TakeSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	var persisted RegistrySnapshot
	if err := json.Unmarshal(snapshotBytes, &persisted); err != nil {
		t.Fatal(err)
	}
	reopened := NewValidatorRegistry()
	reopened.RestoreFromSnapshot(persisted)
	reopenedRecord, exists := reopened.GetSlashedEvent(verified.EventID())
	if !exists || !reopenedRecord.Completed || !reopenedRecord.CorrelationComplete ||
		reopenedRecord.ProofHash != correlatedRecord.ProofHash ||
		!reflect.DeepEqual(reopenedRecord.SlashProof, correlatedRecord.SlashProof) ||
		!reflect.DeepEqual(reopenedRecord.CorrelationReplacementLots, correlatedRecord.CorrelationReplacementLots) {
		t.Fatal("registry snapshot did not preserve the correlation replay fence and owner recovery lots")
	}

	if err := utxos.RollbackBlock(correlationBlock); err != nil {
		t.Fatal(err)
	}
	correlationRollback()
	afterCorrelationRollback, _ := registry.GetSlashedEvent(verified.EventID())
	if afterCorrelationRollback.CorrelationComplete || afterCorrelationRollback.Completed ||
		afterCorrelationRollback.CorrelationTotalBatches != 0 {
		t.Fatal("correlation rollback left its completion fence or batch progress")
	}
	if err := utxos.ApplyBlock(correlationBlock); err != nil {
		t.Fatal(err)
	}
	if err := registry.ReplayBlockStakeTxs(correlationTxs, correlationHeight); err != nil {
		t.Fatalf("replay delayed correlation: %v", err)
	}
	replayedCorrelation, _ := registry.GetSlashedEvent(verified.EventID())
	if !replayedCorrelation.Completed || !replayedCorrelation.CorrelationComplete {
		t.Fatal("restart replay did not restore the completed correlation penalty")
	}
	if err := registry.ValidateBlockStakeTxs(correlationTxs, correlationHeight); err == nil {
		t.Fatal("completed correlation settlement replay was accepted again")
	}
}

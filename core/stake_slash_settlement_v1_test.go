package core

import (
	"bytes"
	"encoding/json"
	"reflect"
	"sort"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func makeSlashSettlementFixture(t *testing.T, lotAmounts []uint64) (
	genesis crypto.Hash32,
	valPriv crypto.ValidatorPrivKey,
	valPub crypto.ValidatorPubKey,
	ownerKeys *crypto.WalletKeyPair,
	ownerOutputs []OwnedUTXO,
	migAuth StakeCollateralMigrationAuthorizationV2,
	proof SlashBlockProof,
	registry *ValidatorRegistry,
	utxos *UTXOSet,
) {
	t.Helper()
	var err error
	genesis = crypto.HashStr("slash-settlement-genesis-v1")
	valPriv, valPub, err = crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	ownerKeys, err = crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	utxos = NewUTXOSet()
	registry = NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	if err := registry.ConfigureStakeWithdrawalV2(genesis, 10); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureStakeCollateralMigrationV1(genesis, 10); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureStakeSlashSettlementV1(genesis, 12); err != nil {
		t.Fatal(err)
	}

	var totalStake uint64
	lots := make([]StakeCollateralLot, len(lotAmounts))
	ownerOutputs = make([]OwnedUTXO, len(lotAmounts))
	migLots := make([]StakeCollateralMigrationLotV1, len(lotAmounts))
	for i, amt := range lotAmounts {
		stealth, err := crypto.CreateStealthOutput(ownerKeys.Spend.Public, ownerKeys.View.Public)
		if err != nil {
			t.Fatal(err)
		}
		blind, err := crypto.NewBlindFactor()
		if err != nil {
			t.Fatal(err)
		}
		commit, err := crypto.Commit(amt, blind)
		if err != nil {
			t.Fatal(err)
		}
		txHash := crypto.HashBytes([]byte("slash-lot-tx"), []byte{byte(i), byte(i >> 8)})
		utxos.Add(&UTXO{
			TxHash:       txHash,
			OutputIndex:  0,
			OneTimePub:   stealth.OneTimePub,
			TxPubKey:     stealth.TxPubKey,
			AmountCommit: commit,
			BlockHeight:  2,
		})
		if err := utxos.MarkStaked(txHash, 0); err != nil {
			t.Fatal(err)
		}
		sourcePriv, err := crypto.AddScalars(ownerKeys.Spend.Private, stealth.HsScalar)
		if err != nil {
			t.Fatal(err)
		}
		keyImage, _, err := crypto.ProveKeyImage(sourcePriv, stealth.OneTimePub, []byte("stake-v4-ki"))
		if err != nil {
			t.Fatal(err)
		}
		lots[i] = StakeCollateralLot{
			TxHash:        txHash,
			OutputIndex:   0,
			Amount:        amt,
			Blind:         blind,
			DepositHeight: 5,
			StakeKeyImage: keyImage,
		}
		ownerOutputs[i] = OwnedUTXO{
			UTXO: UTXO{
				TxHash:       txHash,
				OutputIndex:  0,
				OneTimePub:   stealth.OneTimePub,
				TxPubKey:     stealth.TxPubKey,
				AmountCommit: commit,
				BlockHeight:  2,
			},
			Amount:   amt,
			Blind:    blind,
			HsScalar: stealth.HsScalar,
		}
		migLots[i] = StakeCollateralMigrationLotV1{
			TxHash:      txHash,
			OutputIndex: 0,
			Amount:      amt,
			Blind:       blind,
		}
		totalStake += amt
	}

	registry.mu.Lock()
	registry.validators[valPub.Hex()] = &ValidatorEntry{
		PubKey:                    append(crypto.ValidatorPubKey(nil), valPub...),
		StakeNAPR:                 totalStake,
		Status:                    ValidatorActive,
		ActivationEpoch:           0,
		CollateralLots:            lots,
		StakeDepositIndexComplete: true,
		StakeGeneration:           1,
	}
	registry.mu.Unlock()

	// Migrate lots in batches of up to StakeCollateralMigrationMaxLots (16)
	// using V2 owner-authorized recovery keys.
	migNonce := uint64(1)
	var allMigratedLots []StakeCollateralMigrationLotV1
	for start := 0; start < len(migLots); start += StakeCollateralMigrationMaxLotsV1 {
		end := start + StakeCollateralMigrationMaxLotsV1
		if end > len(migLots) {
			end = len(migLots)
		}
		batchAuth := StakeCollateralMigrationAuthorizationV2{
			Genesis:      genesis,
			PubKey:       append(crypto.ValidatorPubKey(nil), valPub...),
			Generation:   1,
			Nonce:        migNonce,
			ExpiryHeight: 50,
		}
		batchLots := make([]StakeCollateralMigrationLotV1, end-start)
		for j := start; j < end; j++ {
			lot := migLots[j]
			srcPriv, err := crypto.AddScalars(ownerKeys.Spend.Private, ownerOutputs[j].HsScalar)
			if err != nil {
				t.Fatal(err)
			}
			recPub, err := StakeCollateralRecoveryPublicV2(ownerOutputs[j].OneTimePub, batchAuth, lot)
			if err != nil {
				t.Fatal(err)
			}
			lot.RecoveryOneTimePub = recPub
			ctx := StakeCollateralMigrationOwnerContextV2(batchAuth, lot)
			lot.OwnerKeyImage, lot.OwnerProof, err = crypto.ProveKeyImage(srcPriv, ownerOutputs[j].OneTimePub, ctx)
			if err != nil {
				t.Fatal(err)
			}
			batchLots[j-start] = lot
		}
		sort.Slice(batchLots, func(a, b int) bool {
			if cmp := bytes.Compare(batchLots[a].TxHash[:], batchLots[b].TxHash[:]); cmp != 0 {
				return cmp < 0
			}
			return batchLots[a].OutputIndex < batchLots[b].OutputIndex
		})
		batchAuth.Lots = batchLots
		extra, err := EncodeStakeCollateralMigrationExtraV2(batchAuth)
		if err != nil {
			t.Fatal(err)
		}
		migTx := Transaction{Version: TxVersionStake, Extra: extra}
		if _, err := registry.ApplyBlockStakeTxs([]Transaction{migTx}, 11); err != nil {
			t.Fatalf("apply migration batch %d: %v", migNonce, err)
		}
		if migNonce == 1 {
			migAuth = batchAuth
		}
		allMigratedLots = append(allMigratedLots, batchLots...)
		migNonce++
	}
	_ = allMigratedLots

	parentHeader := BlockHeader{
		Version:      WitnessHeaderVersion,
		Height:       11,
		PrevHash:     genesis,
		MerkleRoot:   crypto.HashStr("parent-merkle"),
		Timestamp:    1_700_000_011,
		Round:        11,
		ValidatorPub: valPub,
	}
	if err := parentHeader.Sign(valPriv); err != nil {
		t.Fatal(err)
	}
	first := BlockHeader{
		Version:      WitnessHeaderVersion,
		Height:       12,
		PrevHash:     parentHeader.Hash(),
		MerkleRoot:   crypto.HashStr("branch-a"),
		Timestamp:    1_700_000_012,
		Round:        12,
		ValidatorPub: valPub,
	}
	second := BlockHeader{
		Version:      WitnessHeaderVersion,
		Height:       12,
		PrevHash:     parentHeader.Hash(),
		MerkleRoot:   crypto.HashStr("branch-b"),
		Timestamp:    1_700_000_012,
		Round:        12,
		ValidatorPub: valPub,
	}
	if err := first.Sign(valPriv); err != nil {
		t.Fatal(err)
	}
	if err := second.Sign(valPriv); err != nil {
		t.Fatal(err)
	}
	proof = SlashBlockProof{First: first, Second: second}
	replacementPriv, replacementPub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	authorityFork := &ValidatorAuthorityFork{
		Version: 1, Genesis: genesis, Height: 100,
		Parent:   crypto.HashStr("settlement-test-authority-parent"),
		Identity: valPub, Replacement: replacementPub,
		RegistrySHA256: crypto.HashStr("settlement-test-authority-registry"),
	}
	authorityFork.Possession, err = replacementPriv.Sign(authorityFork.Message())
	if err != nil {
		t.Fatal(err)
	}

	registry.SetSlashProofVerifier(func(p SlashBlockProof, inclusionHeight uint64) (VerifiedSlashBlockProof, error) {
		return VerifySlashBlockProof(p, SlashBlockContext{
			Genesis:             genesis,
			ActivationHeight:    12,
			AuthorityFork:       authorityFork,
			InclusionHeight:     inclusionHeight,
			Retention:           SlashBlockUntilCollateralReturn,
			InclusionParentHash: first.Hash(),
			CheckpointHash:      crypto.HashStr("settlement-test-checkpoint"),
			ValidateRetainedCollateral: func(parentHash crypto.Hash32, parentHeight uint64, validator crypto.ValidatorPubKey, offenseHeight uint64) error {
				return nil
			},
			ValidateStateCheckpoint: func(uint64, crypto.Hash32, uint64) error { return nil },
			Parent:                  parentHeader,
			ParentHash:              parentHeader.Hash(),
			CanonicalHash:           first.Hash(),
			Committee:               []crypto.ValidatorPubKey{valPub},
			ValidateCandidate: func(parentHash crypto.Hash32, header BlockHeader) error {
				return nil
			},
		})
	})

	return genesis, valPriv, valPub, ownerKeys, ownerOutputs, migAuth, proof, registry, utxos
}

func TestStakeSlashSettlementSingleAndMultiBatchExactBurnRollbackAndReopen(t *testing.T) {
	// 19 lots (> 16 MaxSlashSettlementBatchLots) with remainders to test
	// multi-batch settlement, aggregate floor(10%) burn, withdrawal blocking
	// mid-settlement, replay fence, rollback, and snapshot reopen.
	lotAmounts := make([]uint64, 19)
	var expectedExposure uint64
	for i := range lotAmounts {
		lotAmounts[i] = MinStakeNAPR/10 + uint64(i%9) + 1
		expectedExposure += lotAmounts[i]
	}
	expectedBurn := expectedExposure / 10
	expectedRemaining := expectedExposure - expectedBurn

	genesis, valPriv, valPub, ownerKeys, _, _, proof, registry, utxos := makeSlashSettlementFixture(t, lotAmounts)
	entry, ok := registry.GetEntry(valPub)
	if !ok {
		t.Fatal("validator missing")
	}

	txs, err := BuildStakeSlashSettlementTxsV1(genesis, proof, &entry, utxos)
	if err != nil {
		t.Fatalf("BuildStakeSlashSettlementTxsV1: %v", err)
	}
	if len(txs) != 2 {
		t.Fatalf("got %d batches for 19 lots, want 2", len(txs))
	}

	// Pre-activation rejection (height 11 < 12).
	if err := registry.ValidateBlockStakeTxs(txs[:1], 11); err == nil {
		t.Fatal("pre-activation slash settlement was accepted")
	}
	// Mempool must reject consensus-only settlement tx.
	if err := NewMempool(DefaultMempoolConfig()).Add(txs[0]); err == nil {
		t.Fatal("mempool admitted slash settlement tx")
	}
	// Out-of-order batch 1 before batch 0 must fail.
	if err := registry.ValidateBlockStakeTxs(txs[1:], 13); err == nil {
		t.Fatal("out-of-order batch 1 accepted before batch 0")
	}

	// Snapshot before applying batch 0 to verify rollback restores exact state.
	beforeRegJSON, _ := json.Marshal(registry.TakeSnapshot())
	beforeUTXOSnap := utxos.TakeSnapshot()
	toMap := func(list []*UTXO) map[UTXOKey]UTXO {
		m := make(map[UTXOKey]UTXO, len(list))
		for _, u := range list {
			m[UTXOKey{TxHash: u.TxHash, OutputIndex: u.OutputIndex}] = *u
		}
		return m
	}

	block0 := &Block{Header: BlockHeader{Height: 13}, Txs: []Transaction{txs[0]}}
	verifier := NewTxVerifier(utxos)
	if err := verifier.VerifyTxAtHeight(&txs[0], 13); err != nil {
		t.Fatalf("VerifyTxAtHeight batch 0: %v", err)
	}
	if err := utxos.ApplyBlock(block0); err != nil {
		t.Fatalf("UTXO ApplyBlock batch 0: %v", err)
	}
	rb0, err := registry.ApplyBlockStakeTxs(block0.Txs, 13)
	if err != nil {
		t.Fatalf("ApplyBlockStakeTxs batch 0: %v", err)
	}

	// Rollback batch 0 and confirm exact pre-block restoration.
	rb0()
	if err := utxos.RollbackBlock(block0); err != nil {
		t.Fatalf("UTXO RollbackBlock batch 0: %v", err)
	}
	afterRbRegJSON, _ := json.Marshal(registry.TakeSnapshot())
	afterRbUTXOSnap := utxos.TakeSnapshot()
	if string(beforeRegJSON) != string(afterRbRegJSON) {
		t.Fatal("registry rollback did not restore exact pre-slash state")
	}
	if !reflect.DeepEqual(toMap(beforeUTXOSnap.ActiveUTXOs), toMap(afterRbUTXOSnap.ActiveUTXOs)) ||
		!reflect.DeepEqual(toMap(beforeUTXOSnap.StakedUTXOs), toMap(afterRbUTXOSnap.StakedUTXOs)) {
		t.Fatal("UTXO rollback did not restore exact pre-slash state")
	}

	// Now apply batch 0 for real.
	if err := registry.ValidateBlockStakeTxs(block0.Txs, 13); err != nil {
		t.Fatalf("ValidateBlockStakeTxs batch 0: %v", err)
	}
	if err := utxos.ApplyBlock(block0); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.ApplyBlockStakeTxs(block0.Txs, 13); err != nil {
		t.Fatal(err)
	}

	// While batch 1 is still pending, validator withdrawal, deposit top-up,
	// and collateral migration MUST all be blocked so the validator cannot
	// deadlock batch 1 by mutating CollateralLots.
	wSig, err := valPriv.Sign(StakeSignMsg(StakeWithdraw, valPub, 0))
	if err != nil {
		t.Fatal(err)
	}
	withdrawExtra, err := EncodeStakeExtra(StakeWithdraw, valPub, 0, wSig)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.ValidateBlockStakeTxs([]Transaction{{Version: TxVersionStake, Extra: withdrawExtra}}, 14); err == nil {
		t.Fatal("withdrawal was allowed while multi-batch slash settlement was pending")
	}
	// Regression: top-up StakeDeposit while batch 1 is pending must be rejected.
	topupStealth, err := crypto.CreateStealthOutput(ownerKeys.Spend.Public, ownerKeys.View.Public)
	if err != nil {
		t.Fatal(err)
	}
	topupBlind, err := crypto.NewBlindFactor()
	if err != nil {
		t.Fatal(err)
	}
	topupCommit, err := crypto.Commit(MinStakeNAPR, topupBlind)
	if err != nil {
		t.Fatal(err)
	}
	topupTxHash := crypto.HashStr("mid-slash-topup")
	utxos.Add(&UTXO{
		TxHash: topupTxHash, OutputIndex: 0,
		OneTimePub: topupStealth.OneTimePub, TxPubKey: topupStealth.TxPubKey,
		AmountCommit: topupCommit, BlockHeight: 13,
	})
	topupSig, err := valPriv.Sign(StakeSignMsgV2(StakeDeposit, valPub, MinStakeNAPR, topupTxHash, 0))
	if err != nil {
		t.Fatal(err)
	}
	topupExtra, err := EncodeStakeExtraV2(StakeDeposit, valPub, MinStakeNAPR, topupSig, topupTxHash, 0, topupBlind)
	if err != nil {
		t.Fatal(err)
	}
	topupTx := Transaction{Version: TxVersionStake, Extra: topupExtra}
	if err := registry.ValidateBlockStakeTxs([]Transaction{topupTx}, 14); err == nil {
		t.Fatal("StakeDeposit top-up was allowed while multi-batch slash settlement was pending (deadlock risk)")
	}
	if _, err := registry.ApplyBlockStakeTxs([]Transaction{topupTx}, 14); err == nil {
		t.Fatal("ApplyBlockStakeTxs allowed StakeDeposit top-up during pending multi-batch slash")
	}

	// Apply batch 1 (final batch).
	block1 := &Block{Header: BlockHeader{Height: 14}, Txs: []Transaction{txs[1]}}
	if err := verifier.VerifyTxAtHeight(&txs[1], 14); err != nil {
		t.Fatalf("VerifyTxAtHeight batch 1: %v", err)
	}
	if err := registry.ValidateBlockStakeTxs(block1.Txs, 14); err != nil {
		t.Fatalf("ValidateBlockStakeTxs batch 1: %v", err)
	}
	if err := utxos.ApplyBlock(block1); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.ApplyBlockStakeTxs(block1.Txs, 14); err != nil {
		t.Fatal(err)
	}

	// Verify exact burn, active remainder outputs, consumed staked collateral,
	// validator ejection, and durable replay fence.
	burn0, ok0, err0 := txs[0].SlashBurnAmount()
	burn1, ok1, err1 := txs[1].SlashBurnAmount()
	if !ok0 || err0 != nil || !ok1 || err1 != nil || burn0+burn1 != expectedBurn {
		t.Fatalf("aggregate burn mismatch: got %d+%d, want %d", burn0, burn1, expectedBurn)
	}
	p0, _ := DecodeStakeSlashSettlementExtraV1(txs[0].Extra)
	p1, _ := DecodeStakeSlashSettlementExtraV1(txs[1].Extra)
	if p0.BatchRemainingNAPR+p1.BatchRemainingNAPR != expectedRemaining {
		t.Fatalf("aggregate remainder mismatch: got %d, want %d",
			p0.BatchRemainingNAPR+p1.BatchRemainingNAPR, expectedRemaining)
	}
	afterEntry, _ := registry.GetEntry(valPub)
	if afterEntry.Status != ValidatorExited || afterEntry.StakeNAPR != 0 || len(afterEntry.CollateralLots) != 0 {
		t.Fatalf("validator not cleanly exited after full slash: status=%v stake=%d lots=%d",
			afterEntry.Status, afterEntry.StakeNAPR, len(afterEntry.CollateralLots))
	}
	eventID, _ := SlashBlockEventID(genesis, proof.First.Height, valPub)
	rec, ok := registry.GetSlashedEvent(eventID)
	if !ok || !rec.Completed || rec.TotalBurnNAPR != expectedBurn || rec.SettledBurnNAPR != expectedBurn {
		t.Fatalf("unexpected slash event record: %+v", rec)
	}
	// Replay fence: repeated delivery of batch 0 must fail.
	if err := registry.ValidateBlockStakeTxs(block0.Txs, 15); err == nil {
		t.Fatal("replay fence failed: completed slash offense accepted a second time")
	}

	// Snapshot reopen preserves exact slashed state and replay fence.
	snapRaw, err := json.Marshal(registry.TakeSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	var decodedSnap RegistrySnapshot
	if err := json.Unmarshal(snapRaw, &decodedSnap); err != nil {
		t.Fatal(err)
	}
	reopened := NewValidatorRegistry()
	reopened.RestoreFromSnapshot(decodedSnap)
	reopened.SetUTXOSet(utxos)
	if err := reopened.ConfigureStakeWithdrawalV2(genesis, 10); err != nil {
		t.Fatal(err)
	}
	if err := reopened.ConfigureStakeCollateralMigrationV1(genesis, 10); err != nil {
		t.Fatal(err)
	}
	if err := reopened.ConfigureStakeSlashSettlementV1(genesis, 12); err != nil {
		t.Fatal(err)
	}
	reopenedRec, ok := reopened.GetSlashedEvent(eventID)
	if !ok || !reflect.DeepEqual(reopenedRec, rec) {
		t.Fatalf("reopened registry lost slash event fence: got %+v, want %+v", reopenedRec, rec)
	}
	if err := reopened.ValidateBlockStakeTxs(block0.Txs, 15); err == nil {
		t.Fatal("reopened registry allowed duplicate slash settlement")
	}
}

func TestStakeSlashSettlementV2SupersedesLegacyV1(t *testing.T) {
	_, _, _, _, _, _, proof, registry, utxos := makeSlashSettlementFixture(t, []uint64{MinStakeNAPR})
	entry, ok := registry.GetEntry(proof.First.ValidatorPub)
	if !ok {
		t.Fatal("validator missing")
	}
	txs, err := BuildStakeSlashSettlementTxsV1(
		crypto.HashStr("slash-settlement-genesis-v1"), proof, &entry, utxos,
	)
	if err != nil {
		t.Fatalf("BuildStakeSlashSettlementTxsV1: %v", err)
	}
	if err := registry.ConfigureStakeSlashSettlementV2(100); err != nil {
		t.Fatalf("configure V2 activation: %v", err)
	}
	if err := registry.ValidateBlockStakeTxs(txs[:1], 13); err != nil {
		t.Fatalf("legacy settlement should remain valid before V2 activation: %v", err)
	}
	if err := registry.ValidateBlockStakeTxs(txs[:1], 100); err == nil {
		t.Fatal("legacy V1 settlement was accepted at the V2 activation height")
	}
	if _, err := registry.ApplyBlockStakeTxs(txs[:1], 100); err == nil {
		t.Fatal("ApplyBlockStakeTxs accepted a superseded V1 settlement")
	}
	if err := registry.ReplayBlockStakeTxs(txs[:1], 100); err == nil {
		t.Fatal("ReplayBlockStakeTxs accepted a superseded V1 settlement")
	}
}

func TestStakeSlashSettlementRejectsTamperedOutputAndInvalidProof(t *testing.T) {
	genesis, _, valPub, _, _, _, proof, registry, utxos := makeSlashSettlementFixture(t, []uint64{MinStakeNAPR})
	entry, _ := registry.GetEntry(valPub)
	txs, err := BuildStakeSlashSettlementTxsV1(genesis, proof, &entry, utxos)
	if err != nil {
		t.Fatal(err)
	}

	// Tampered output key must fail.
	badKey := txs[0]
	badKey.Outputs = append([]Output(nil), txs[0].Outputs...)
	badKey.Outputs[0].OneTimePub[0] ^= 0xff
	if err := registry.ValidateBlockStakeTxs([]Transaction{badKey}, 13); err == nil {
		t.Fatal("tampered slash output public key was accepted")
	}

	// Invalid slash proof (corrupted signature) must fail.
	badProof := proof
	badProof.Second.Signature = append([]byte(nil), proof.Second.Signature...)
	badProof.Second.Signature[0] ^= 0x01
	badPayload, _ := DecodeStakeSlashSettlementExtraV1(txs[0].Extra)
	badPayload.SlashProof = badProof
	badExtra, err := EncodeStakeSlashSettlementExtraV1(badPayload)
	if err != nil {
		t.Fatal(err)
	}
	badProofTx := txs[0]
	badProofTx.Extra = badExtra
	if err := registry.ValidateBlockStakeTxs([]Transaction{badProofTx}, 13); err == nil {
		t.Fatal("invalid block signature in slash proof was accepted")
	}
}

func TestSettlementBatchCountUsesCeilingAndRejectsNegativeInput(t *testing.T) {
	tests := []struct {
		cuts int
		want uint32
	}{
		{cuts: 0, want: 0},
		{cuts: 1, want: 1},
		{cuts: MaxSlashSettlementBatchLots, want: 1},
		{cuts: MaxSlashSettlementBatchLots + 1, want: 2},
		{cuts: MaxSlashSettlementBatchLots * 4, want: 4},
	}
	for _, test := range tests {
		got, err := settlementBatchCount(test.cuts)
		if err != nil || got != test.want {
			t.Fatalf("settlementBatchCount(%d) = %d, %v; want %d, nil",
				test.cuts, got, err, test.want)
		}
	}
	if _, err := settlementBatchCount(-1); err == nil {
		t.Fatal("negative cut count was accepted")
	}
}

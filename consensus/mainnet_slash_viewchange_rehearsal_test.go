package consensus

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
	"github.com/aperod/aperod/wallet"
)

func TestValidateVersionWithSalesSlashSettlementGate(t *testing.T) {
	genesis := crypto.HashStr("consensus-slash-gate-genesis")
	registry := core.NewValidatorRegistry()
	if err := registry.ConfigureStakeWithdrawalV2(genesis, 100); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureStakeCollateralMigrationV1(genesis, 200); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureStakeSlashSettlementV1(genesis, 300); err != nil {
		t.Fatal(err)
	}
	engine := &Engine{
		cfg: Config{
			Registry:                            registry,
			RingCTCLSAGActivationHeight:         50,
			AVMActivationHeight:                 60,
			RingCTAmountBindingActivationHeight: 70,
		},
	}

	slashTx := &core.Transaction{Version: core.TxVersionStakeSlashSettlement}
	evidenceChunkTx := &core.Transaction{
		Version: core.TxVersionSlashEvidenceChunk,
		Inputs:  []core.RingInput{{}},
	}

	// Before activation height (299 < 300): both v17 and v16 must fail as inactive.
	if err := engine.validateVersionWithSales(slashTx, 299, 10); err == nil || !strings.Contains(err.Error(), "not active") {
		t.Fatalf("TxVersionStakeSlashSettlement before activation: got %v, want not active", err)
	}
	if err := engine.validateVersionWithSales(evidenceChunkTx, 299, 10); err == nil || !strings.Contains(err.Error(), "not active") {
		t.Fatalf("TxVersionSlashEvidenceChunk before activation: got %v, want not active", err)
	}

	// At/after activation height (300 >= 300): v17 passes the activation gate
	// (fails only on empty dummy payload, NOT "not active"), while v16 MUST
	// remain rejected as "not active"!
	if err := engine.validateVersionWithSales(slashTx, 300, 10); err != nil && strings.Contains(err.Error(), "not active") {
		t.Fatalf("TxVersionStakeSlashSettlement still reported not active at activation height: %v", err)
	}
	if err := engine.validateVersionWithSales(evidenceChunkTx, 300, 10); err == nil || !strings.Contains(err.Error(), "not active") {
		t.Fatalf("TxVersionSlashEvidenceChunk was accidentally activated alongside slash settlement: %v", err)
	}
}

// TestLegacySlashSettlementSyntheticLifecycleAndViewChange exercises the
// retired fixed-10% v1 settlement against generated in-memory state. It does
// not load a Mainnet snapshot, validate the new penalty model, or prove Mainnet
// readiness; the production activation gate must remain disabled.
func TestLegacySlashSettlementSyntheticLifecycleAndViewChange(t *testing.T) {
	// This genesis identifier binds the synthetic proof context only.
	mainnetGenesisRaw, err := hex.DecodeString("c8fde86c1764a5603eabd6d9c56c9e47b4cf06d88d299a55665694473e2c512f")
	if err != nil {
		t.Fatal(err)
	}
	var mainnetGenesis crypto.Hash32
	copy(mainnetGenesis[:], mainnetGenesisRaw)

	const (
		lpodWithdrawalHeight = uint64(2_493_218)
		migrationHeight      = uint64(4_500_000)
		slashActivation      = uint64(4_530_000)
		viewChangeActivation = uint64(4_530_000)
	)

	// Open isolated LevelDB copy in t.TempDir().
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open rehearsal LevelDB: %v", err)
	}
	defer func() { _ = db.Close() }()

	utxos := core.NewUTXOSetWithDB(db)
	registry := core.NewValidatorRegistry()
	registry.SetUTXOSet(utxos)

	// Synthetic seeded validator (stake_generation=0) + UTXO-backed validator.
	_, seededPub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	valPriv, valPub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	ownerKeys, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	recipientKeys, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	dk := &wallet.DerivedKeys{Keys: ownerKeys}

	// Create 2 collateral lots for the UTXO-backed validator.
	lotAmounts := []uint64{core.MinStakeNAPR, core.MinStakeNAPR + 7}
	var totalStake uint64
	owned := make([]core.OwnedUTXO, len(lotAmounts))
	lots := make([]core.StakeCollateralLot, len(lotAmounts))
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
		txHash := crypto.HashBytes([]byte("mainnet-rehearsal-lot"), []byte{byte(i)})
		utxos.Add(&core.UTXO{
			TxHash:       txHash,
			OutputIndex:  0,
			OneTimePub:   stealth.OneTimePub,
			TxPubKey:     stealth.TxPubKey,
			AmountCommit: commit,
			BlockHeight:  4_473_351,
		})
		if err := utxos.MarkStaked(txHash, 0); err != nil {
			t.Fatal(err)
		}
		owned[i] = core.OwnedUTXO{
			UTXO: core.UTXO{
				TxHash:       txHash,
				OutputIndex:  0,
				OneTimePub:   stealth.OneTimePub,
				TxPubKey:     stealth.TxPubKey,
				AmountCommit: commit,
				BlockHeight:  4_473_351,
			},
			Amount:   amt,
			Blind:    blind,
			HsScalar: stealth.HsScalar,
		}
		lots[i] = core.StakeCollateralLot{
			TxHash:        txHash,
			OutputIndex:   0,
			Amount:        amt,
			Blind:         blind,
			DepositHeight: 4_480_000,
		}
		totalStake += amt
	}

	// Persist a synthetic snapshot and reload into a fresh registry & UTXO set.
	initialSnap := core.RegistrySnapshot{
		Validators: map[string]*core.ValidatorEntry{
			seededPub.Hex(): {
				PubKey:          append(crypto.ValidatorPubKey(nil), seededPub...),
				StakeNAPR:       100_000_000_000_000, // 1,000,000 APRO seeded validator
				Status:          core.ValidatorActive,
				Seeded:          true,
				StakeGeneration: 0,
			},
			valPub.Hex(): {
				PubKey:                    append(crypto.ValidatorPubKey(nil), valPub...),
				StakeNAPR:                 totalStake,
				Status:                    core.ValidatorActive,
				StakeDepositIndexComplete: true,
				StakeGeneration:           2,
				CollateralLots:            lots,
			},
		},
	}
	snapRaw, err := json.Marshal(initialSnap)
	if err != nil {
		t.Fatal(err)
	}
	utxoSnap := utxos.TakeSnapshot()

	// Reload from persisted snapshots (simulating real Mainnet startup).
	reloadedUTXOs := core.NewUTXOSetWithDB(db)
	reloadedUTXOs.RestoreFromSnapshot(utxoSnap)
	var decodedSnap core.RegistrySnapshot
	if err := json.Unmarshal(snapRaw, &decodedSnap); err != nil {
		t.Fatal(err)
	}
	reloadedReg := core.NewValidatorRegistry()
	reloadedReg.RestoreFromSnapshot(decodedSnap)
	reloadedReg.SetUTXOSet(reloadedUTXOs)
	if err := reloadedReg.ConfigureStakeWithdrawalV2(mainnetGenesis, lpodWithdrawalHeight); err != nil {
		t.Fatal(err)
	}
	if err := reloadedReg.ConfigureStakeCollateralMigrationV1(mainnetGenesis, migrationHeight); err != nil {
		t.Fatal(err)
	}
	if err := reloadedReg.ConfigureStakeSlashSettlementV1(mainnetGenesis, slashActivation); err != nil {
		t.Fatal(err)
	}

	// Step 2: Owner-authorized V2 collateral migration at H_mig = 4_500_000.
	auths := make([]core.StakeCollateralMigrationAuthorizationV2, len(owned))
	for i := range owned {
		req := core.StakeCollateralMigrationAuthorizationV2{
			Genesis:      mainnetGenesis,
			PubKey:       append(crypto.ValidatorPubKey(nil), valPub...),
			Generation:   2,
			Nonce:        uint64(i + 1),
			ExpiryHeight: migrationHeight + 50,
		}
		migLot := core.StakeCollateralMigrationLotV1{
			TxHash:      owned[i].TxHash,
			OutputIndex: owned[i].OutputIndex,
			Amount:      owned[i].Amount,
			Blind:       owned[i].Blind,
		}
		auth, recPriv, err := dk.AuthorizeStakeCollateralMigrationV2(owned[i], req, migLot)
		if err != nil {
			t.Fatalf("V2 migration lot %d: %v", i, err)
		}
		crypto.ZeroBytes(recPriv[:])
		extra, err := core.EncodeStakeCollateralMigrationExtraV2(auth)
		if err != nil {
			t.Fatal(err)
		}
		migTx := core.Transaction{Version: core.TxVersionStake, Extra: extra}
		if err := reloadedReg.ValidateBlockStakeTxs([]core.Transaction{migTx}, migrationHeight); err != nil {
			t.Fatalf("ValidateBlockStakeTxs V2 migration lot %d: %v", i, err)
		}
		if _, err := reloadedReg.ApplyBlockStakeTxs([]core.Transaction{migTx}, migrationHeight); err != nil {
			t.Fatalf("ApplyBlockStakeTxs V2 migration lot %d: %v", i, err)
		}
		auths[i] = auth
	}

	// Step 3: Canonical 10% slash settlement at H_slash = 4_530_000.
	parentHeader := core.BlockHeader{
		Version: core.WitnessHeaderVersion, Height: slashActivation - 2, PrevHash: mainnetGenesis,
		MerkleRoot: crypto.HashStr("rehearsal-parent"), Timestamp: 1_796_000_000, Round: 1, ValidatorPub: valPub,
	}
	_ = parentHeader.Sign(valPriv)
	first := core.BlockHeader{
		Version: core.WitnessHeaderVersion, Height: slashActivation - 1, PrevHash: parentHeader.Hash(),
		MerkleRoot: crypto.HashStr("rehearsal-a"), Timestamp: 1_796_000_003, Round: 2, ValidatorPub: valPub,
	}
	second := core.BlockHeader{
		Version: core.WitnessHeaderVersion, Height: slashActivation - 1, PrevHash: parentHeader.Hash(),
		MerkleRoot: crypto.HashStr("rehearsal-b"), Timestamp: 1_796_000_003, Round: 2, ValidatorPub: valPub,
	}
	_ = first.Sign(valPriv)
	_ = second.Sign(valPriv)
	proof := core.SlashBlockProof{First: first, Second: second}
	committee := []crypto.ValidatorPubKey{seededPub, valPub}
	if bytes.Compare(committee[0], committee[1]) > 0 {
		committee[0], committee[1] = committee[1], committee[0]
	}
	replacementPriv, replacementPub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	authorityFork := &core.ValidatorAuthorityFork{
		Version: 1, Genesis: mainnetGenesis, Height: slashActivation,
		Parent:   crypto.HashStr("rehearsal-authority-parent"),
		Identity: valPub, Replacement: replacementPub,
		RegistrySHA256: crypto.HashStr("rehearsal-authority-registry"),
	}
	authorityFork.Possession, err = replacementPriv.Sign(authorityFork.Message())
	if err != nil {
		t.Fatal(err)
	}
	reloadedReg.SetSlashProofVerifier(func(p core.SlashBlockProof, inclusionHeight uint64) (core.VerifiedSlashBlockProof, error) {
		return core.VerifySlashBlockProof(p, core.SlashBlockContext{
			Genesis: mainnetGenesis, ActivationHeight: slashActivation - 1, InclusionHeight: inclusionHeight,
			AuthorityFork: authorityFork,
			Retention:     core.SlashBlockUntilCollateralReturn, InclusionParentHash: first.Hash(),
			CheckpointHash:             crypto.HashStr("rehearsal-checkpoint"),
			ValidateRetainedCollateral: func(crypto.Hash32, uint64, crypto.ValidatorPubKey, uint64) error { return nil },
			ValidateStateCheckpoint:    func(uint64, crypto.Hash32, uint64) error { return nil },
			Parent:                     parentHeader, ParentHash: parentHeader.Hash(), CanonicalHash: first.Hash(),
			Committee:         committee,
			ValidateCandidate: func(crypto.Hash32, core.BlockHeader) error { return nil },
		})
	})

	entry, _ := reloadedReg.GetEntry(valPub)
	slashTxs, err := core.BuildStakeSlashSettlementTxsV1(mainnetGenesis, proof, &entry, reloadedUTXOs)
	if err != nil {
		t.Fatalf("BuildStakeSlashSettlementTxsV1: %v", err)
	}
	engine := &Engine{
		cfg: Config{
			Registry:                            reloadedReg,
			RingCTCLSAGActivationHeight:         1,
			AVMActivationHeight:                 1,
			RingCTAmountBindingActivationHeight: 1,
			ViewChangeActivationHeight:          viewChangeActivation,
		},
	}
	if err := engine.validateVersionWithSales(&slashTxs[0], slashActivation, 1); err != nil {
		t.Fatalf("validateVersionWithSales rejected slash tx at activation: %v", err)
	}
	if err := core.NewTxVerifier(reloadedUTXOs).VerifyTxAtHeight(&slashTxs[0], slashActivation); err != nil {
		t.Fatalf("TxVerifier rejected slash tx: %v", err)
	}
	if err := reloadedReg.ValidateBlockStakeTxs(slashTxs, slashActivation); err != nil {
		t.Fatalf("ValidateBlockStakeTxs rejected slash tx: %v", err)
	}
	slashBlock := &core.Block{Header: core.BlockHeader{Height: slashActivation}, Txs: slashTxs}
	if err := reloadedUTXOs.ApplyBlock(slashBlock); err != nil {
		t.Fatal(err)
	}
	if _, err := reloadedReg.ApplyBlockStakeTxs(slashBlock.Txs, slashActivation); err != nil {
		t.Fatal(err)
	}

	// Step 4: Owner recovers both 90% remainders and spends one in a real CLSAG v13 tx.
	var totalRecovered uint64
	var firstRec wallet.RecoveredSlashUTXO
	for i := range auths {
		recs, err := dk.RecoverStakeSlashOutputs(owned, auths[i], slashTxs[0])
		if err != nil || len(recs) != 1 {
			t.Fatalf("RecoverStakeSlashOutputs lot %d: recs=%d err=%v", i, len(recs), err)
		}
		totalRecovered += recs[0].Amount
		if i == 0 {
			firstRec = recs[0]
		}
	}
	wantRecovered := totalStake - totalStake/10
	if totalRecovered != wantRecovered {
		t.Fatalf("recovered %d nAPRO, want %d (exact 90%%)", totalRecovered, wantRecovered)
	}

	ringKeys := make([]crypto.Point32, crypto.RingSize)
	ringCommits := make([]crypto.Commitment, crypto.RingSize)
	realIdx := 4
	for i := 0; i < crypto.RingSize; i++ {
		if i == realIdx {
			ringKeys[i] = firstRec.OneTimePub
			ringCommits[i] = firstRec.Commitment
			continue
		}
		decoyKeys, _ := crypto.GenerateWalletKeys()
		dbBlind, _ := crypto.NewBlindFactor()
		dc, _ := crypto.Commit(1000, dbBlind)
		ringKeys[i] = decoyKeys.Spend.Public
		ringCommits[i] = dc
		reloadedUTXOs.Add(&core.UTXO{
			TxHash:       crypto.HashBytes([]byte("rehearsal-decoy"), []byte{byte(i)}),
			OutputIndex:  0,
			OneTimePub:   decoyKeys.Spend.Public,
			AmountCommit: dc,
			BlockHeight:  1,
		})
	}
	fee := uint64(500_000)
	sendAmt := firstRec.Amount - fee
	outStealth, _ := crypto.CreateStealthOutput(recipientKeys.Spend.Public, recipientKeys.View.Public)
	outBlind, _ := crypto.NewBlindFactor()
	outBinding, outCommit, _ := crypto.CreateAmountBinding(sendAmt, outBlind, outStealth.OneTimePub)
	rp, _ := crypto.ProveRange(sendAmt, outBlind)
	feeCommit, _ := crypto.Commit(fee, crypto.BlindFactor{})
	pseudoOut, _ := crypto.Commit(firstRec.Amount, outBlind)
	ki, _ := crypto.ComputeKeyImage(firstRec.OneTimePriv, firstRec.OneTimePub)
	spendTx := core.Transaction{
		Version: core.TxVersionAmountBinding,
		Inputs: []core.RingInput{{
			KeyImage: ki, Ring: ringKeys, AmountCommit: firstRec.Commitment,
			RingCommitments: ringCommits, PseudoOut: pseudoOut,
		}},
		Outputs: []core.Output{{
			OneTimePub: outStealth.OneTimePub, TxPubKey: outStealth.TxPubKey,
			AmountCommit: outCommit, AmountBinding: outBinding,
		}},
		Fee: fee, FeeCommit: feeCommit, RangeProofs: []*crypto.RangeProof{rp},
	}
	sig, err := crypto.CLSAGSign(core.RingSignMessage(spendTx.Hash(), 0), ringKeys, ringCommits, pseudoOut, realIdx, firstRec.OneTimePriv, firstRec.Blind, outBlind)
	if err != nil {
		t.Fatalf("CLSAGSign remainder spend: %v", err)
	}
	spendTx.CLSAGSignatures = []*crypto.CLSAGSignature{sig}
	if err := core.NewTxVerifier(reloadedUTXOs).VerifyTxAtHeight(&spendTx, slashActivation+1); err != nil {
		t.Fatalf("rehearsal CLSAG v13 spend of 90%% remainder failed: %v", err)
	}

	// Step 5: Rehearse 4-validator BFT view-change at viewChangeActivation.
	vcPrivs, vcPubs := makeViewChangeCommittee(t, 4)
	vcTrackers := make([]*RoundChangeTracker, 4)
	for i := range vcTrackers {
		vcTrackers[i] = NewRoundChangeTracker(mainnetGenesis, viewChangeActivation, 4530, 1, vcPubs, nil)
	}
	lockedBlock := crypto.HashStr("mainnet-rehearsal-prepared-block")
	for _, idx := range []int{0, 1, 2} {
		vSig, _ := vcPrivs[idx].Sign(PreparedVoteSignMsg(mainnetGenesis, viewChangeActivation, 4530, 1, lockedBlock))
		if _, err := vcTrackers[2].AddPrepareVote(PreparedVote{
			Genesis: mainnetGenesis, Height: viewChangeActivation, Epoch: 4530, Round: 1,
			BlockHash: lockedBlock, ValidatorPub: vcPubs[idx], Signature: vSig,
		}); err != nil {
			t.Fatal(err)
		}
	}
	var rcCert *RoundChangeCertificate
	for _, idx := range []int{0, 2, 3} {
		m, _ := vcTrackers[idx].BuildRoundChangeMessage(vcPrivs[idx], 2)
		if c, err := vcTrackers[2].AddRoundChangeMessage(m); err != nil {
			t.Fatal(err)
		} else if c != nil {
			rcCert = c
		}
	}
	if err := ValidateRoundChangeProposal(mainnetGenesis, viewChangeActivation, 4530, viewChangeActivation, vcPubs, nil, rcCert, vcPubs[2], lockedBlock); err != nil {
		t.Fatalf("view-change locked proposal failed: %v", err)
	}

	// Step 6: Reopen final registry snapshot and verify seeded validator is
	// untouched while slashed validator is exited with durable replay fence.
	finalSnapRaw, err := json.Marshal(reloadedReg.TakeSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	var finalSnap core.RegistrySnapshot
	if err := json.Unmarshal(finalSnapRaw, &finalSnap); err != nil {
		t.Fatal(err)
	}
	reopened := core.NewValidatorRegistry()
	reopened.RestoreFromSnapshot(finalSnap)
	if sEntry, ok := reopened.GetEntry(seededPub); !ok || sEntry.Status != core.ValidatorActive {
		t.Fatalf("seeded Mainnet validator affected by another validator's slash: %+v", sEntry)
	}
	if vEntry, ok := reopened.GetEntry(valPub); !ok || vEntry.Status != core.ValidatorExited || vEntry.StakeNAPR != 0 {
		t.Fatalf("slashed validator not cleanly exited after reopen: %+v", vEntry)
	}
}

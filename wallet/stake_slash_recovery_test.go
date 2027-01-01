package wallet

import (
	"fmt"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func TestRecoverAndSpendStakeSlashRemainderOutputInCLSAGV13(t *testing.T) {
	genesis := crypto.HashStr("wallet-slash-recovery-genesis")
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
	dk := &DerivedKeys{Keys: ownerKeys}

	utxos := core.NewUTXOSet()
	registry := core.NewValidatorRegistry()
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

	// Fund owner collateral UTXO and stake it.
	stakeAmount := core.MinStakeNAPR
	stealth, err := crypto.CreateStealthOutput(ownerKeys.Spend.Public, ownerKeys.View.Public)
	if err != nil {
		t.Fatal(err)
	}
	blind, err := crypto.NewBlindFactor()
	if err != nil {
		t.Fatal(err)
	}
	commit, err := crypto.Commit(stakeAmount, blind)
	if err != nil {
		t.Fatal(err)
	}
	srcTxHash := crypto.HashStr("owner-stake-source")
	utxos.Add(&core.UTXO{
		TxHash:       srcTxHash,
		OutputIndex:  0,
		OneTimePub:   stealth.OneTimePub,
		TxPubKey:     stealth.TxPubKey,
		AmountCommit: commit,
		BlockHeight:  2,
	})
	if err := utxos.MarkStaked(srcTxHash, 0); err != nil {
		t.Fatal(err)
	}
	owned := core.OwnedUTXO{
		UTXO: core.UTXO{
			TxHash:       srcTxHash,
			OutputIndex:  0,
			OneTimePub:   stealth.OneTimePub,
			TxPubKey:     stealth.TxPubKey,
			AmountCommit: commit,
			BlockHeight:  2,
		},
		Amount:   stakeAmount,
		Blind:    blind,
		HsScalar: stealth.HsScalar,
	}

	// Seed registry entry via snapshot restore so CollateralLots is populated.
	registry.RestoreFromSnapshot(core.RegistrySnapshot{
		Validators: map[string]*core.ValidatorEntry{
			valPub.Hex(): {
				PubKey:                    append(crypto.ValidatorPubKey(nil), valPub...),
				StakeNAPR:                 stakeAmount,
				Status:                    core.ValidatorActive,
				StakeDepositIndexComplete: true,
				StakeGeneration:           1,
				CollateralLots: []core.StakeCollateralLot{{
					TxHash:        srcTxHash,
					OutputIndex:   0,
					Amount:        stakeAmount,
					Blind:         blind,
					DepositHeight: 5,
				}},
			},
		},
	})

	// Owner authorizes V2 recovery migration (owner-only, no validator co-sig needed).
	authReq := core.StakeCollateralMigrationAuthorizationV2{
		Genesis:      genesis,
		PubKey:       append(crypto.ValidatorPubKey(nil), valPub...),
		Generation:   1,
		Nonce:        1,
		ExpiryHeight: 50,
	}
	migLot := core.StakeCollateralMigrationLotV1{
		TxHash:      srcTxHash,
		OutputIndex: 0,
		Amount:      stakeAmount,
		Blind:       blind,
	}
	auth, recPriv, err := dk.AuthorizeStakeCollateralMigrationV2(owned, authReq, migLot)
	if err != nil {
		t.Fatalf("AuthorizeStakeCollateralMigrationV2: %v", err)
	}
	crypto.ZeroBytes(recPriv[:])
	migExtra, err := core.EncodeStakeCollateralMigrationExtraV2(auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.ApplyBlockStakeTxs([]core.Transaction{{Version: core.TxVersionStake, Extra: migExtra}}, 11); err != nil {
		t.Fatalf("apply V2 migration: %v", err)
	}

	// Double-sign proof and canonical settlement.
	parentHeader := core.BlockHeader{
		Height: 11, PrevHash: genesis,
		MerkleRoot: core.MerkleRoot(nil), Timestamp: 1_700_000_011, Round: 11, ValidatorPub: valPub,
	}
	_ = parentHeader.Sign(valPriv)
	first := core.BlockHeader{
		Height: 12, PrevHash: parentHeader.Hash(),
		MerkleRoot: core.MerkleRoot(nil), Timestamp: 1_700_000_012, Round: 12, ValidatorPub: valPub,
	}
	second := core.BlockHeader{
		Height: 12, PrevHash: parentHeader.Hash(),
		MerkleRoot: core.MerkleRoot(nil), Timestamp: 1_700_000_013, Round: 12, ValidatorPub: valPub,
	}
	_ = first.Sign(valPriv)
	_ = second.Sign(valPriv)
	proof := core.SlashBlockProof{First: first, Second: second}
	authorityReplacementKey, authorityReplacement, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	authorityFork := &core.ValidatorAuthorityFork{
		Version: 1, Genesis: genesis, Height: 13, Parent: first.Hash(),
		Identity: valPub, Replacement: authorityReplacement,
		RegistrySHA256: crypto.HashStr("wallet-recovery-authority-registry"),
	}
	authorityFork.Possession, err = authorityReplacementKey.Sign(authorityFork.Message())
	if err != nil {
		t.Fatal(err)
	}
	registry.SetSlashProofVerifier(func(p core.SlashBlockProof, inclusionHeight uint64) (core.VerifiedSlashBlockProof, error) {
		bodies := map[crypto.Hash32]core.Block{
			p.First.Hash():  {Header: p.First},
			p.Second.Hash(): {Header: p.Second},
		}
		checkpoint := crypto.HashStr("wallet-test-checkpoint")
		return core.VerifySlashBlockProof(p, core.SlashBlockContext{
			Genesis: genesis, ActivationHeight: 12, InclusionHeight: inclusionHeight,
			Retention: core.SlashBlockUntilCollateralReturn, InclusionParentHash: first.Hash(),
			CheckpointHash: checkpoint, AuthorityFork: authorityFork,
			ValidateRetainedCollateral: func(parentHash crypto.Hash32, parentHeight uint64,
				validator crypto.ValidatorPubKey, offense uint64) error {
				if parentHash != first.Hash() || parentHeight != first.Height ||
					offense != first.Height || !validator.Equals(valPub) {
					return fmt.Errorf("wrong retained-collateral context")
				}
				return nil
			},
			ValidateStateCheckpoint: func(height uint64, hash crypto.Hash32, activation uint64) error {
				if height != 11 || hash != checkpoint || activation != 12 {
					return fmt.Errorf("wrong replay checkpoint")
				}
				return nil
			},
			Parent: parentHeader, ParentHash: parentHeader.Hash(), CanonicalHash: first.Hash(),
			Committee: []crypto.ValidatorPubKey{valPub},
			ValidateCandidate: func(parentHash crypto.Hash32, header core.BlockHeader) error {
				candidate, ok := bodies[header.Hash()]
				if parentHash != parentHeader.Hash() || !ok || candidate.Header.Hash() != header.Hash() {
					return fmt.Errorf("candidate body mismatch")
				}
				return candidate.Validate()
			},
		})
	})

	entry, _ := registry.GetEntry(valPub)
	txs, err := core.BuildStakeSlashSettlementTxsV1(genesis, proof, &entry, utxos)
	if err != nil {
		t.Fatalf("BuildStakeSlashSettlementTxsV1: %v", err)
	}
	block := &core.Block{Header: core.BlockHeader{Height: 13}, Txs: txs}
	if err := utxos.ApplyBlock(block); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.ApplyBlockStakeTxs(block.Txs, 13); err != nil {
		t.Fatal(err)
	}

	// Owner wallet recovers the 90% remainder output.
	recovered, err := dk.RecoverStakeSlashOutputs([]core.OwnedUTXO{owned}, auth, txs[0])
	if err != nil {
		t.Fatalf("RecoverStakeSlashOutputs: %v", err)
	}
	wantRemainder := stakeAmount - stakeAmount/10
	if len(recovered) != 1 || recovered[0].Amount != wantRemainder {
		t.Fatalf("recovered=%+v, want 1 output with %d nAPRO", recovered, wantRemainder)
	}
	rec := recovered[0]

	// Prove the owner can actually SPEND the 90% remainder in a real CLSAG v13 transaction!
	ringKeys := make([]crypto.Point32, crypto.RingSize)
	ringCommits := make([]crypto.Commitment, crypto.RingSize)
	realIdx := 3
	for i := 0; i < crypto.RingSize; i++ {
		if i == realIdx {
			ringKeys[i] = rec.OneTimePub
			ringCommits[i] = rec.Commitment
			continue
		}
		dkKeys, _ := crypto.GenerateWalletKeys()
		db, _ := crypto.NewBlindFactor()
		dc, _ := crypto.Commit(1000, db)
		ringKeys[i] = dkKeys.Spend.Public
		ringCommits[i] = dc
		utxos.Add(&core.UTXO{
			TxHash:       crypto.HashBytes([]byte("decoy"), []byte{byte(i)}),
			OutputIndex:  0,
			OneTimePub:   dkKeys.Spend.Public,
			AmountCommit: dc,
			BlockHeight:  1,
		})
	}

	fee := uint64(500_000)
	sendAmt := rec.Amount - fee
	outStealth, err := crypto.CreateStealthOutput(recipientKeys.Spend.Public, recipientKeys.View.Public)
	if err != nil {
		t.Fatal(err)
	}
	outBlind, err := crypto.NewBlindFactor()
	if err != nil {
		t.Fatal(err)
	}
	outBinding, outCommit, err := crypto.CreateAmountBinding(sendAmt, outBlind, outStealth.OneTimePub)
	if err != nil {
		t.Fatal(err)
	}
	rp, err := crypto.ProveRange(sendAmt, outBlind)
	if err != nil {
		t.Fatal(err)
	}
	feeCommit, err := crypto.Commit(fee, crypto.BlindFactor{})
	if err != nil {
		t.Fatal(err)
	}
	// Balance: pseudoBlind = outBlind + 0 = outBlind
	pseudoOut, err := crypto.Commit(rec.Amount, outBlind)
	if err != nil {
		t.Fatal(err)
	}
	ki, err := crypto.ComputeKeyImage(rec.OneTimePriv, rec.OneTimePub)
	if err != nil {
		t.Fatal(err)
	}
	spendTx := core.Transaction{
		Version: core.TxVersionAmountBinding,
		Inputs: []core.RingInput{{
			KeyImage:        ki,
			Ring:            ringKeys,
			AmountCommit:    rec.Commitment,
			RingCommitments: ringCommits,
			PseudoOut:       pseudoOut,
		}},
		Outputs: []core.Output{{
			OneTimePub:    outStealth.OneTimePub,
			TxPubKey:      outStealth.TxPubKey,
			AmountCommit:  outCommit,
			AmountBinding: outBinding,
		}},
		Fee:         fee,
		FeeCommit:   feeCommit,
		RangeProofs: []*crypto.RangeProof{rp},
	}
	sigMsg := core.RingSignMessage(spendTx.Hash(), 0)
	sig, err := crypto.CLSAGSign(sigMsg, ringKeys, ringCommits, pseudoOut, realIdx, rec.OneTimePriv, rec.Blind, outBlind)
	if err != nil {
		t.Fatalf("CLSAGSign remainder spend: %v", err)
	}
	spendTx.CLSAGSignatures = []*crypto.CLSAGSignature{sig}

	if err := core.NewTxVerifier(utxos).VerifyTxAtHeight(&spendTx, 14); err != nil {
		t.Fatalf("owner could not spend recovered 90%% slash remainder: %v", err)
	}
}

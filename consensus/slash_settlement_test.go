package consensus

import (
	"fmt"
	"io"
	"log/slog"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
	"github.com/aperod/aperod/wallet"
)

func TestDoubleProposalIsRecordedAndSettled(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const activation, offense = uint64(100), uint64(101)

	priv, pub, err := crypto.GenerateValidatorKey()
	must(err)
	_, otherPub, err := crypto.GenerateValidatorKey()
	must(err)
	authorityReplacementKey, authorityReplacement, err := crypto.GenerateValidatorKey()
	must(err)
	db, err := store.Open(t.TempDir())
	must(err)
	defer func() { must(db.Close()) }()

	header := func(height uint64, prev crypto.Hash32, label string, round uint32) core.BlockHeader {
		h := core.BlockHeader{
			Height: height, PrevHash: prev, Round: round,
			MerkleRoot: core.MerkleRoot(nil), Timestamp: 1_796_000_000 + int64(len(label)), ValidatorPub: pub,
		}
		must(h.Sign(priv))
		return h
	}
	chain := core.NewChain()
	genesisBlock := &core.Block{Header: core.BlockHeader{ValidatorPub: pub}}
	must(chain.SetGenesis(genesisBlock))
	genesis := genesisBlock.Hash()
	save := func(b *core.Block) {
		must(db.PutBlock(b.Hash(), &store.StoredBlock{Height: b.Header.Height, Hash: b.Hash()}))
	}
	save(genesisBlock)
	for height := uint64(1); height <= offense; height++ {
		b := &core.Block{Header: header(height, chain.Tip().Hash(), "canonical", uint32(height))}
		must(chain.AddBlock(b))
		save(b)
	}
	canonical := chain.Tip()
	authorityFork := &core.ValidatorAuthorityFork{
		Version: 1, Genesis: genesis, Height: offense + 1, Parent: canonical.Hash(),
		Identity: pub, Replacement: authorityReplacement,
		RegistrySHA256: crypto.HashStr("slash-settlement-authority-registry"),
	}
	authorityFork.Possession, err = authorityReplacementKey.Sign(authorityFork.Message())
	must(err)
	must(db.SaveFinalityCommitteeSnapshot(store.FinalityCommitteeSnapshot{
		Version: 1, Epoch: offense / core.EpochLength,
		Validators: []crypto.ValidatorPubKey{pub}, BFTThresholdPPM: 666_667,
	}))

	// One offender with a migrated collateral lot, one honest validator.
	keys, err := crypto.GenerateWalletKeys()
	must(err)
	stealth, err := crypto.CreateStealthOutput(keys.Spend.Public, keys.View.Public)
	must(err)
	blind, err := crypto.NewBlindFactor()
	must(err)
	amount := core.MinStakeNAPR
	commit, err := crypto.Commit(amount, blind)
	must(err)
	source := core.UTXO{
		TxHash: crypto.HashStr("lot"), OneTimePub: stealth.OneTimePub, TxPubKey: stealth.TxPubKey,
		AmountCommit: commit, BlockHeight: 90,
	}
	utxos := core.NewUTXOSet()
	utxos.Add(&source)
	must(utxos.MarkStaked(source.TxHash, 0))
	registry := core.NewValidatorRegistry()
	baseline := core.RegistrySnapshot{Validators: map[string]*core.ValidatorEntry{
		pub.Hex(): {
			PubKey: pub, StakeNAPR: amount, Status: core.ValidatorActive,
			StakeDepositIndexComplete: true, StakeGeneration: 1,
			CollateralLots: []core.StakeCollateralLot{{TxHash: source.TxHash, Amount: amount, Blind: blind, DepositHeight: 90}},
		},
		otherPub.Hex(): {PubKey: otherPub, StakeNAPR: 100 * amount, Status: core.ValidatorActive},
	}}
	registry.RestoreFromSnapshot(baseline)
	registry.SetUTXOSet(utxos)
	must(registry.ConfigureStakeWithdrawalV2(genesis, 50))
	must(registry.ConfigureStakeCollateralMigrationV1(genesis, activation))
	must(registry.ConfigureValidatorPenaltyV2Genesis(genesis))
	must(registry.ConfigureValidatorPenaltyV2(activation))
	must(registry.ConfigureStakeSlashSettlementV2(activation))
	verifier := db.SlashHeaderVerifier(genesis, activation, nil)
	registry.SetSlashProofVerifier(verifier)

	owner := &wallet.DerivedKeys{Keys: keys}
	auth, _, err := owner.AuthorizeStakeCollateralMigrationV2(
		core.OwnedUTXO{UTXO: source, Amount: amount, Blind: blind, HsScalar: stealth.HsScalar},
		core.StakeCollateralMigrationAuthorizationV2{Genesis: genesis, PubKey: pub, Generation: 1, Nonce: 1, ExpiryHeight: 200},
		core.StakeCollateralMigrationLotV1{TxHash: source.TxHash, Amount: amount, Blind: blind},
	)
	must(err)
	extra, err := core.EncodeStakeCollateralMigrationExtraV2(auth)
	must(err)
	stakeTx := core.Transaction{Version: core.TxVersionStake, Extra: extra}
	_, err = registry.ApplyBlockStakeTxs([]core.Transaction{stakeTx}, offense)
	must(err)

	engine := &Engine{
		cfg: Config{
			Registry: registry, Store: db, SlashBlockProofVerifier: verifier,
			StakeSlashSettlementV2ActivationHeight: activation,
		},
		chain: chain,
		log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	count := func() int {
		ids, _, err := db.ListSlashHeaderEvidence()
		must(err)
		return len(ids)
	}

	// Negative controls: none of these is a double proposal.
	engine.recordSlashEvidence(canonical)
	engine.recordSlashEvidence(&core.Block{Header: header(offense, canonical.Header.PrevHash, "other-round", 7)})
	engine.recordSlashEvidence(&core.Block{Header: header(offense, genesis, "other-parent", canonical.Header.Round)})
	forged := header(offense, canonical.Header.PrevHash, "forged", canonical.Header.Round)
	forged.Signature[0] ^= 1
	engine.recordSlashEvidence(&core.Block{Header: forged})
	if count() != 0 || len(engine.slashSettlementTxs(offense+1)) != 0 {
		t.Fatal("non-offense produced evidence")
	}

	conflict := &core.Block{Header: header(offense, canonical.Header.PrevHash, "conflict", canonical.Header.Round)}
	conflictProof := core.SlashBlockProof{First: canonical.Header, Second: conflict.Header}
	engine.recordSlashEvidence(conflict)
	engine.recordSlashEvidence(conflict)
	if count() != 0 {
		t.Fatalf("header-only evidence records = %d, want 0", count())
	}
	if txs, err := registry.BuildStakeSlashBaseSettlementFromProofV2(conflictProof, offense+1); err == nil || len(txs) != 0 {
		t.Fatal("header-only proof authorized a base settlement")
	}

	// Settlement tests use the full verifier with concrete block bodies and an
	// authenticated replay boundary; the production header-only verifier above
	// must never be treated as equivalent.
	fullVerifier := func(proof core.SlashBlockProof, inclusion uint64) (core.VerifiedSlashBlockProof, error) {
		canonicalBlock := chain.GetByHeight(proof.First.Height)
		parentBlock := chain.GetByHeight(proof.First.Height - 1)
		checkpointBlock := chain.GetByHeight(activation - 1)
		inclusionParent := chain.Tip()
		if canonicalBlock == nil || parentBlock == nil || checkpointBlock == nil || inclusionParent == nil {
			return core.VerifiedSlashBlockProof{}, fmt.Errorf("test replay history unavailable")
		}
		bodies := map[crypto.Hash32]core.Block{
			canonicalBlock.Hash(): *canonicalBlock,
			conflict.Hash():       *conflict,
		}
		checkpointHash := checkpointBlock.Hash()
		return core.VerifySlashBlockProof(proof, core.SlashBlockContext{
			Genesis: genesis, ActivationHeight: activation, InclusionHeight: inclusion,
			Retention:           core.SlashBlockUntilCollateralReturn,
			InclusionParentHash: inclusionParent.Hash(), CheckpointHash: checkpointHash,
			ValidateRetainedCollateral: func(parentHash crypto.Hash32, parentHeight uint64,
				validator crypto.ValidatorPubKey, offenseHeight uint64) error {
				if parentHash != inclusionParent.Hash() || parentHeight != inclusionParent.Header.Height ||
					offenseHeight != offense || string(validator) != string(pub) {
					return fmt.Errorf("wrong retained-collateral context")
				}
				return nil
			},
			Parent: parentBlock.Header, ParentHash: parentBlock.Hash(),
			CanonicalHash: canonicalBlock.Hash(), Committee: []crypto.ValidatorPubKey{pub},
			AuthorityFork: authorityFork,
			ValidateStateCheckpoint: func(height uint64, hash crypto.Hash32, gotActivation uint64) error {
				if height != activation-1 || hash != checkpointHash || gotActivation != activation {
					return fmt.Errorf("wrong authenticated replay checkpoint")
				}
				return nil
			},
			ValidateCandidate: func(parentHash crypto.Hash32, header core.BlockHeader) error {
				if parentHash != parentBlock.Hash() {
					return fmt.Errorf("candidate has the wrong parent")
				}
				candidate, ok := bodies[header.Hash()]
				if !ok || candidate.Header.Hash() != header.Hash() {
					return fmt.Errorf("candidate body is unavailable or mismatched")
				}
				return candidate.Validate()
			},
		})
	}
	fullVerified, err := fullVerifier(conflictProof, offense+1)
	if err != nil || !fullVerified.FullBodiesVerified() {
		t.Fatalf("test full verifier rejected its controls: verified=%t err=%v",
			fullVerified.FullBodiesVerified(), err)
	}
	registry.SetSlashProofVerifier(fullVerifier)
	engine.cfg.SlashBlockProofVerifier = fullVerifier
	engine.recordSlashEvidence(conflict)
	engine.recordSlashEvidence(conflict)
	if count() != 1 {
		t.Fatalf("fully verified evidence records = %d, want 1", count())
	}

	apply := func(height uint64, txs []core.Transaction) {
		t.Helper()
		block := &core.Block{Header: core.BlockHeader{Height: height}, Txs: txs}
		must(registry.ValidateBlockStakeTxs(txs, height))
		must(core.NewTxVerifier(utxos).VerifyBlockWithValidatedSystemPenalties(block))
		must(utxos.ApplyBlock(block))
		_, err := registry.ApplyBlockStakeTxs(txs, height)
		must(err)
	}
	base := engine.withSlashSettlement([]core.Transaction{stakeTx}, offense+1)
	if len(base) != 1 || !base[0].IsStakeSlashSettlementV2() {
		t.Fatalf("proposal = %d txs, want only the settlement", len(base))
	}
	history := map[uint64][]core.Transaction{offense: {stakeTx}, offense + 1: base}
	apply(offense+1, base)
	entry, _ := registry.GetEntry(pub)
	burn := amount / core.ValidatorSlashingBasePenaltyQuotient
	if entry.Status != core.ValidatorExited || entry.StakeNAPR != amount-burn {
		t.Fatalf("after base: %+v", entry)
	}
	if len(engine.slashSettlementTxs(offense+2)) != 0 {
		t.Fatal("offense settled twice")
	}

	due := offense + 1 + core.ValidatorSlashingCorrelationDelayEpochs*core.EpochLength
	height := (due + core.EpochLength - 1) / core.EpochLength * core.EpochLength
	if len(engine.slashSettlementTxs(height-core.EpochLength)) != 0 {
		t.Fatal("correlation included early")
	}
	correlation := engine.slashSettlementTxs(height)
	if len(correlation) != 1 {
		t.Fatalf("correlation txs = %d", len(correlation))
	}
	history[height] = correlation
	apply(height, correlation)
	if len(engine.slashSettlementTxs(height+core.EpochLength)) != 0 {
		t.Fatal("correlation settled twice")
	}
	if honest, _ := registry.GetEntry(otherPub); honest.StakeNAPR != 100*amount || honest.Status != core.ValidatorActive {
		t.Fatalf("honest validator changed: %+v", honest)
	}

	// Restart without a snapshot: rebuild the registry from stake blocks, both
	// block by block and over a UTXO set that already sits at the tip.
	rebuild := func(set *core.UTXOSet, applyOutputs bool) {
		t.Helper()
		restored := core.NewValidatorRegistry()
		restored.RestoreFromSnapshot(baseline)
		restored.SetUTXOSet(set)
		// Replaying the original deposit block marks its lot as staked.
		set.MarkStakedKnown(source.TxHash, 0, &source)
		must(restored.ConfigureStakeWithdrawalV2(genesis, 50))
		must(restored.ConfigureStakeCollateralMigrationV1(genesis, activation))
		must(restored.ConfigureValidatorPenaltyV2Genesis(genesis))
		must(restored.ConfigureValidatorPenaltyV2(activation))
		must(restored.ConfigureStakeSlashSettlementV2(activation))
		restored.SetSlashProofVerifier(fullVerifier)
		for _, at := range []uint64{offense, offense + 1, height} {
			if applyOutputs {
				must(set.ApplyBlock(&core.Block{Header: core.BlockHeader{Height: at}, Txs: history[at]}))
			}
			must(restored.ReplayBlockStakeTxs(history[at], at))
		}
		want, _ := registry.GetEntry(pub)
		got, _ := restored.GetEntry(pub)
		if got.StakeNAPR != want.StakeNAPR || got.Status != want.Status ||
			len(got.CollateralLots) != len(want.CollateralLots) {
			t.Fatalf("replayed entry = %+v, want %+v", got, want)
		}
	}
	scanned := core.NewUTXOSet()
	scanned.Add(&source)
	rebuild(scanned, true)
	// The persistent output index loads every output at once, including
	// collateral that a later settlement consumes.
	indexed := core.NewUTXOSet()
	indexed.Add(&source)
	for _, at := range []uint64{offense, offense + 1, height} {
		must(indexed.ApplyBlock(&core.Block{Header: core.BlockHeader{Height: at}, Txs: history[at]}))
	}
	rebuild(indexed, false)
}

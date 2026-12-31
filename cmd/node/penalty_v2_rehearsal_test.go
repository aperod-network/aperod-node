package main

import (
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
	"github.com/aperod/aperod/wallet"
)

// TestPenaltyV2LifecycleRehearsal runs base slash, restart, correlation,
// rollback, hold release and owner spend. By default the surrounding state is
// synthetic. With both variables set it is the real registry and UTXO set of a
// consistent Mainnet copy:
//
//	APEROD_PENALTY_REHEARSAL_DB       disposable clone of chain.db
//	APEROD_PENALTY_REHEARSAL_SNAPSHOT snapshot-v2-<height>.json.gz
//
// The offender, its collateral, the parent header and the two proposals are
// always test data.
func TestPenaltyV2LifecycleRehearsal(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	const (
		tip        = uint64(4_301_741)
		activation = uint64(4_301_700)
		offense    = tip + 1
		inclusion  = tip + 2
		lotCount   = 17 // forces two settlement batches
	)
	genesis := crypto.HashStr("penalty-rehearsal-synthetic-genesis")
	var base startupSnapshot

	dbPath, snapPath := os.Getenv("APEROD_PENALTY_REHEARSAL_DB"), os.Getenv("APEROD_PENALTY_REHEARSAL_SNAPSHOT")
	real := dbPath != "" || snapPath != ""
	if real {
		file, err := os.Open(snapPath) // #nosec G304 G703 -- operator-supplied rehearsal input
		must(err)
		zr, err := gzip.NewReader(file)
		must(err)
		must(json.NewDecoder(zr).Decode(&base))
		must(zr.Close())
		must(file.Close())
		db, err := store.OpenReadOnly(dbPath)
		must(err)
		defer func() { must(db.Close()) }()
		genesisHash, err := db.GetBlockHashByHeight(0)
		must(err)
		tipHash, err := db.GetBlockHashByHeight(tip)
		must(err)
		if base.Version != snapVersion || base.TipHeight != tip ||
			base.TipHashHex != hex.EncodeToString(tipHash[:]) {
			t.Fatalf("snapshot %d/%s is not bound to the copied chain", base.TipHeight, base.TipHashHex)
		}
		genesis = genesisHash
	} else {
		_, pub, err := crypto.GenerateValidatorKey()
		must(err)
		base.Registry.Validators = map[string]*core.ValidatorEntry{pub.Hex(): {
			PubKey: pub, StakeNAPR: 1_000 * core.MinStakeNAPR, Status: core.ValidatorActive,
			StakeDepositIndexComplete: true, StakeGeneration: 1,
		}}
		for i := 0; i < crypto.RingSize; i++ {
			keys, err := crypto.GenerateWalletKeys()
			must(err)
			blind, err := crypto.NewBlindFactor()
			must(err)
			commit, err := crypto.Commit(1000, blind)
			must(err)
			base.UTXOs.ActiveUTXOs = append(base.UTXOs.ActiveUTXOs, &core.UTXO{
				TxHash:     crypto.HashBytes([]byte("rehearsal-decoy"), []byte{byte(i)}),
				OneTimePub: keys.Spend.Public, AmountCommit: commit, BlockHeight: 1,
			})
		}
	}

	offenderPriv, offenderPub, err := crypto.GenerateValidatorKey()
	must(err)
	offender := offenderPub.Hex()
	ownerKeys, err := crypto.GenerateWalletKeys()
	must(err)
	recipient, err := crypto.GenerateWalletKeys()
	must(err)
	owner := &wallet.DerivedKeys{Keys: ownerKeys}

	// The untouched-validator control: every pre-existing registry entry.
	realValidators, err := json.Marshal(base.Registry.Validators)
	must(err)
	var otherActive uint64
	for _, entry := range base.Registry.Validators {
		if entry.Status == core.ValidatorActive {
			otherActive += entry.StakeNAPR
		}
	}
	if otherActive == 0 {
		t.Fatal("state has no active validator collateral")
	}

	utxos := core.NewUTXOSet()
	utxos.RestoreFromSnapshot(base.UTXOs)
	baseActive := len(utxos.TakeSnapshotView().ActiveUTXOs)

	owned := make([]core.OwnedUTXO, lotCount)
	lots := make([]core.StakeCollateralLot, lotCount)
	var total uint64
	for i := range owned {
		stealth, err := crypto.CreateStealthOutput(ownerKeys.Spend.Public, ownerKeys.View.Public)
		must(err)
		blind, err := crypto.NewBlindFactor()
		must(err)
		// About 10% of the other active collateral: a partial correlation penalty.
		amount := otherActive/(10*lotCount) + uint64(i)
		commit, err := crypto.Commit(amount, blind)
		must(err)
		u := core.UTXO{
			TxHash:     crypto.HashBytes([]byte("rehearsal-lot"), []byte{byte(i)}),
			OneTimePub: stealth.OneTimePub, TxPubKey: stealth.TxPubKey,
			AmountCommit: commit, BlockHeight: activation - 1,
		}
		utxos.Add(&u)
		must(utxos.MarkStaked(u.TxHash, 0))
		owned[i] = core.OwnedUTXO{UTXO: u, Amount: amount, Blind: blind, HsScalar: stealth.HsScalar}
		lots[i] = core.StakeCollateralLot{TxHash: u.TxHash, Amount: amount, Blind: blind, DepositHeight: activation - 1}
		total += amount
	}
	base.Registry.Validators[offender] = &core.ValidatorEntry{
		PubKey: offenderPub, StakeNAPR: total, Status: core.ValidatorActive,
		StakeDepositIndexComplete: true, StakeGeneration: 1, CollateralLots: lots,
	}

	var verifier func(core.SlashBlockProof, uint64) (core.VerifiedSlashBlockProof, error)
	open := func(snapshot core.RegistrySnapshot, set *core.UTXOSet) *core.ValidatorRegistry {
		t.Helper()
		registry := core.NewValidatorRegistry()
		registry.RestoreFromSnapshot(snapshot)
		registry.SetUTXOSet(set)
		must(registry.ConfigureStakeWithdrawalV2(genesis, 2_493_218))
		must(registry.ConfigureStakeCollateralMigrationV1(genesis, activation))
		must(registry.ConfigureValidatorPenaltyV2Genesis(genesis))
		must(registry.ConfigureValidatorPenaltyV2(activation))
		must(registry.ConfigureStakeSlashSettlementV2(activation))
		registry.SetSlashProofVerifier(func(p core.SlashBlockProof, h uint64) (core.VerifiedSlashBlockProof, error) {
			return verifier(p, h)
		})
		return registry
	}
	registry := open(base.Registry, utxos)

	// Owner-authorized V2 migration of every lot.
	lotKeys := make([]wallet.PenaltyCollateralKey, lotCount)
	for i := range owned {
		request := core.StakeCollateralMigrationAuthorizationV2{
			Genesis: genesis, PubKey: offenderPub, Generation: 1,
			Nonce: uint64(i + 1), ExpiryHeight: tip + 50,
		}
		source := core.StakeCollateralMigrationLotV1{
			TxHash: owned[i].TxHash, Amount: owned[i].Amount, Blind: owned[i].Blind,
		}
		auth, _, err := owner.AuthorizeStakeCollateralMigrationV2(owned[i], request, source)
		must(err)
		lotKeys[i], err = owner.MigratedPenaltyCollateralKey(owned[i], auth, auth.Lots[0])
		must(err)
		extra, err := core.EncodeStakeCollateralMigrationExtraV2(auth)
		must(err)
		txs := []core.Transaction{{Version: core.TxVersionStake, Extra: extra}}
		must(registry.ValidateBlockStakeTxs(txs, tip))
		_, err = registry.ApplyBlockStakeTxs(txs, tip)
		must(err)
	}

	// Two conflicting proposals by the test offender.
	header := func(height uint64, prev crypto.Hash32, label string) core.BlockHeader {
		h := core.BlockHeader{
			Height: height, PrevHash: prev,
			MerkleRoot: core.MerkleRoot(nil), Timestamp: 1_796_000_000 + int64(len(label)), ValidatorPub: offenderPub,
		}
		must(h.Sign(offenderPriv))
		return h
	}
	parent := header(tip, genesis, "parent")
	first := header(offense, parent.Hash(), "first")
	second := header(offense, parent.Hash(), "second")
	proof := core.SlashBlockProof{First: first, Second: second}
	authorityReplacementKey, authorityReplacement, err := crypto.GenerateValidatorKey()
	must(err)
	authorityFork := &core.ValidatorAuthorityFork{
		Version: 1, Genesis: genesis, Height: offense + 100, Parent: crypto.HashStr("penalty-rehearsal-authority-parent"),
		Identity: offenderPub, Replacement: authorityReplacement,
		RegistrySHA256: crypto.HashStr("penalty-rehearsal-authority-registry"),
	}
	authorityFork.Possession, err = authorityReplacementKey.Sign(authorityFork.Message())
	must(err)
	candidateBodies := map[crypto.Hash32]core.Block{
		first.Hash():  {Header: first},
		second.Hash(): {Header: second},
	}
	checkpointHash := crypto.HashStr("penalty-rehearsal-checkpoint")
	verifier = func(p core.SlashBlockProof, h uint64) (core.VerifiedSlashBlockProof, error) {
		return core.VerifySlashBlockProof(p, core.SlashBlockContext{
			Genesis: genesis, ActivationHeight: activation, InclusionHeight: h,
			Retention: core.SlashBlockUntilCollateralReturn,
			Parent:    parent, ParentHash: parent.Hash(), CanonicalHash: first.Hash(),
			InclusionParentHash: first.Hash(), CheckpointHash: checkpointHash,
			Committee: []crypto.ValidatorPubKey{offenderPub}, AuthorityFork: authorityFork,
			ValidateRetainedCollateral: func(crypto.Hash32, uint64, crypto.ValidatorPubKey, uint64) error {
				return nil
			},
			ValidateStateCheckpoint: func(height uint64, hash crypto.Hash32, gotActivation uint64) error {
				if height != activation-1 || hash != checkpointHash || gotActivation != activation {
					return fmt.Errorf("wrong synthetic replay checkpoint")
				}
				return nil
			},
			ValidateCandidate: func(parentHash crypto.Hash32, header core.BlockHeader) error {
				candidate, ok := candidateBodies[header.Hash()]
				if parentHash != parent.Hash() || !ok || candidate.Header.Hash() != header.Hash() {
					return fmt.Errorf("synthetic candidate body mismatch")
				}
				return candidate.Validate()
			},
		})
	}
	verified, err := verifier(proof, inclusion)
	must(err)

	// Base slash.
	entry, ok := registry.GetEntry(offenderPub)
	if !ok {
		t.Fatal("offender missing")
	}
	view := utxos.TakeSnapshotView()
	retained, err := core.NewRetainedSlashCollateralState(genesis, verified.InclusionParentHash(), inclusion-1, &entry,
		core.UTXOSnapshot{StakedUTXOs: view.StakedUTXOs, KeyImages: view.KeyImages})
	must(err)
	baseTxs, err := core.BuildStakeSlashBaseSettlementTxsV2(verified, retained, utxos)
	must(err)

	apply := func(registry *core.ValidatorRegistry, set *core.UTXOSet, txs []core.Transaction, height uint64) (*core.Block, func()) {
		t.Helper()
		block := &core.Block{Header: core.BlockHeader{Height: height, PrevHash: verified.InclusionParentHash()}, Txs: txs}
		must(registry.ValidateBlockStakeTxs(txs, height))
		must(core.NewTxVerifier(set).VerifyBlockWithValidatedSlashV2(block))
		must(set.ApplyBlock(block))
		rollback, err := registry.ApplyBlockStakeTxs(txs, height)
		must(err)
		return block, rollback
	}
	apply(registry, utxos, baseTxs, inclusion)

	baseBurn := total / core.ValidatorSlashingBasePenaltyQuotient
	unlock := inclusion + core.ValidatorSlashingWithdrawalDelayEpochs*core.EpochLength
	settled, _ := registry.GetEntry(offenderPub)
	if settled.Status != core.ValidatorExited || settled.StakeNAPR != total-baseBurn ||
		settled.PenaltyCollateralUnlockHeight != unlock {
		t.Fatalf("base state: %+v want burn %d unlock %d", settled, baseBurn, unlock)
	}
	if registry.ValidateBlockStakeTxs(baseTxs, inclusion+1) == nil {
		t.Fatal("repeated base settlement accepted")
	}
	keys := recoverAll(t, lotKeys, baseTxs)
	if len(keys.outputs) != lotCount || keys.total != total-baseBurn {
		t.Fatalf("owner recovered %d outputs/%d after base slash", len(keys.outputs), keys.total)
	}

	// Restart between the two stages.
	raw, err := json.Marshal(registry.TakeSnapshot())
	must(err)
	var persisted core.RegistrySnapshot
	must(json.Unmarshal(raw, &persisted))
	reopenedSet := core.NewUTXOSet()
	reopenedSet.RestoreFromSnapshot(utxos.TakeSnapshotView())
	utxos, registry = reopenedSet, open(persisted, reopenedSet)
	runtime.GC()

	// Delayed correlation, rollback and re-apply.
	due := inclusion + core.ValidatorSlashingCorrelationDelayEpochs*core.EpochLength
	height := (due + core.EpochLength - 1) / core.EpochLength * core.EpochLength
	if _, err := registry.BuildStakeSlashCorrelationSettlementTxsV2(verified.EventID(), height-core.EpochLength); err == nil {
		t.Fatal("correlation built early")
	}
	correlationTxs, err := registry.BuildStakeSlashCorrelationSettlementTxsV2(verified.EventID(), height)
	must(err)
	block, rollback := apply(registry, utxos, correlationTxs, height)
	must(utxos.RollbackBlock(block))
	rollback()
	if record, _ := registry.GetSlashedEvent(verified.EventID()); record.Completed {
		t.Fatal("rollback kept completion fence")
	}
	apply(registry, utxos, correlationTxs, height)

	// Independent arithmetic: min(3 * slashed / active, 1) * stake, capped.
	want := new(big.Int).Mul(new(big.Int).SetUint64(total), big.NewInt(3))
	want.Mul(want, new(big.Int).SetUint64(total)).Quo(want, new(big.Int).SetUint64(otherActive))
	correlationBurn := want.Uint64()
	if !want.IsUint64() || correlationBurn > total-baseBurn {
		correlationBurn = total - baseBurn
	}
	record, _ := registry.GetSlashedEvent(verified.EventID())
	final, _ := registry.GetEntry(offenderPub)
	if !record.Completed || record.TotalBurnNAPR != baseBurn+correlationBurn ||
		final.StakeNAPR != total-baseBurn-correlationBurn {
		t.Fatalf("correlation state: burn=%d stake=%d want correlation %d", record.TotalBurnNAPR, final.StakeNAPR, correlationBurn)
	}
	remainders := recoverAll(t, keys.keys, correlationTxs)
	if remainders.total != final.StakeNAPR || len(remainders.outputs) == 0 {
		t.Fatalf("owner recovered %d, retained %d", remainders.total, final.StakeNAPR)
	}

	// Hold: locked one block before the unlock height, released at it.
	_, err = registry.ApplyBlockStakeTxs(nil, unlock-1)
	must(err)
	spend := remainders.outputs[0]
	if utxos.Get(spend.TxHash, spend.OutputIndex) != nil {
		t.Fatal("remainder spendable before the hold expired")
	}
	_, err = registry.ApplyBlockStakeTxs(nil, unlock)
	must(err)
	for _, out := range remainders.outputs {
		if utxos.Get(out.TxHash, out.OutputIndex) == nil {
			t.Fatal("remainder not released")
		}
	}
	if got := len(utxos.TakeSnapshotView().ActiveUTXOs); got != baseActive+len(remainders.outputs) {
		t.Fatalf("active UTXOs %d, want %d", got, baseActive+len(remainders.outputs))
	}

	// The owner spends one remainder using decoys from the surrounding state.
	ring := []crypto.Point32{spend.OneTimePub}
	commits := []crypto.Commitment{spend.Commitment}
	seen := map[crypto.Point32]bool{spend.OneTimePub: true}
	for _, u := range base.UTXOs.ActiveUTXOs {
		if len(ring) == crypto.RingSize {
			break
		}
		if seen[u.OneTimePub] || u.AmountCommit == (crypto.Commitment{}) || utxos.Get(u.TxHash, u.OutputIndex) == nil {
			continue
		}
		seen[u.OneTimePub] = true
		ring = append(ring, u.OneTimePub)
		commits = append(commits, u.AmountCommit)
	}
	if len(ring) != crypto.RingSize {
		t.Fatalf("only %d ring members", len(ring))
	}
	const fee = uint64(500_000)
	stealth, err := crypto.CreateStealthOutput(recipient.Spend.Public, recipient.View.Public)
	must(err)
	blind, err := crypto.NewBlindFactor()
	must(err)
	binding, commit, err := crypto.CreateAmountBinding(spend.Amount-fee, blind, stealth.OneTimePub)
	must(err)
	rangeProof, err := crypto.ProveRange(spend.Amount-fee, blind)
	must(err)
	feeCommit, err := crypto.Commit(fee, crypto.BlindFactor{})
	must(err)
	pseudo, err := crypto.Commit(spend.Amount, blind)
	must(err)
	image, err := crypto.ComputeKeyImage(spend.OneTimePriv, spend.OneTimePub)
	must(err)
	tx := core.Transaction{
		Version: core.TxVersionAmountBinding,
		Inputs: []core.RingInput{{
			KeyImage: image, Ring: ring, AmountCommit: spend.Commitment,
			RingCommitments: commits, PseudoOut: pseudo,
		}},
		Outputs: []core.Output{{
			OneTimePub: stealth.OneTimePub, TxPubKey: stealth.TxPubKey,
			AmountCommit: commit, AmountBinding: binding,
		}},
		Fee: fee, FeeCommit: feeCommit, RangeProofs: []*crypto.RangeProof{rangeProof},
	}
	signature, err := crypto.CLSAGSign(core.RingSignMessage(tx.Hash(), 0), ring, commits, pseudo, 0,
		spend.OneTimePriv, spend.Blind, blind)
	must(err)
	tx.CLSAGSignatures = []*crypto.CLSAGSignature{signature}
	must(core.NewTxVerifier(utxos).VerifyTxAtHeight(&tx, unlock+1))

	// No pre-existing validator was touched.
	snapshot := registry.TakeSnapshot()
	delete(snapshot.Validators, offender)
	after, err := json.Marshal(snapshot.Validators)
	must(err)
	if string(after) != string(realValidators) {
		t.Fatal("a pre-existing validator entry changed")
	}
	t.Logf("real_state=%t genesis=%x base_utxos=%d other_active_napr=%d stake=%d base_burn=%d correlation_burn=%d returned=%d correlation_height=%d unlock_height=%d",
		real, genesis[:8], baseActive, otherActive, total, baseBurn, correlationBurn, remainders.total, height, unlock)
}

type penaltyRemainders struct {
	outputs []wallet.RecoveredSlashUTXO
	keys    []wallet.PenaltyCollateralKey
	total   uint64
}

func recoverAll(t *testing.T, keys []wallet.PenaltyCollateralKey, txs []core.Transaction) penaltyRemainders {
	t.Helper()
	var result penaltyRemainders
	for _, tx := range txs {
		outputs, err := wallet.RecoverPenaltyRemainders(keys, tx)
		if err != nil {
			t.Fatal(err)
		}
		for _, out := range outputs {
			result.outputs = append(result.outputs, out)
			result.keys = append(result.keys, out.Key())
			result.total += out.Amount
		}
	}
	return result
}

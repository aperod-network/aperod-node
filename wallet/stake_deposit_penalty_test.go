package wallet

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func TestOrdinaryDepositAfterActivationIsPenalizedAndRecovered(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const activation = uint64(100)
	genesis := crypto.HashStr("deposit-genesis")
	priv, pub, err := crypto.GenerateValidatorKey()
	must(err)
	keys, err := crypto.GenerateWalletKeys()
	must(err)
	owner := &DerivedKeys{Keys: keys}

	utxos := core.NewUTXOSet()
	amount := core.MinStakeNAPR
	output := func(label string) (core.OwnedUTXO, crypto.Scalar32) {
		stealth, err := crypto.CreateStealthOutput(keys.Spend.Public, keys.View.Public)
		must(err)
		blind, err := crypto.NewBlindFactor()
		must(err)
		commit, err := crypto.Commit(amount, blind)
		must(err)
		u := core.UTXO{
			TxHash: crypto.HashStr(label), OneTimePub: stealth.OneTimePub,
			TxPubKey: stealth.TxPubKey, AmountCommit: commit, BlockHeight: 90,
		}
		utxos.Add(&u)
		private, err := crypto.AddScalars(keys.Spend.Private, stealth.HsScalar)
		must(err)
		return core.OwnedUTXO{UTXO: u, Amount: amount, Blind: blind, HsScalar: stealth.HsScalar}, private
	}

	registry := core.NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	must(registry.ConfigureStakeKeyImageV4(activation))
	must(registry.ConfigureStakeWithdrawalV2(genesis, 50))
	must(registry.ConfigureStakeCollateralMigrationV1(genesis, activation))
	must(registry.ConfigureValidatorPenaltyV2Genesis(genesis))
	must(registry.ConfigureValidatorPenaltyV2(activation))
	must(registry.ConfigureStakeSlashSettlementV2(activation))

	// An ordinary v4 deposit, exactly as the existing CLI builds it.
	deposit, private := output("deposit")
	ref := deposit.TxHash
	image, proof, err := crypto.ProveKeyImage(private, deposit.OneTimePub,
		core.StakeKeyImageProofContext(core.StakeDeposit, pub, amount, ref, 0, deposit.Blind))
	must(err)
	sig, err := priv.Sign(core.StakeSignMsgV2(core.StakeDeposit, pub, amount, ref, 0))
	must(err)
	extra, err := core.EncodeStakeExtraV4(core.StakeDeposit, pub, amount, sig, ref, 0, deposit.Blind, image, proof)
	must(err)
	txs := []core.Transaction{{Version: core.TxVersionStake, Extra: extra}}
	must(registry.ValidateBlockStakeTxs(txs, activation))
	_, err = registry.ApplyBlockStakeTxs(txs, activation)
	must(err)

	// Older deposit formats could never be debited and are already refused.
	legacy, _ := output("legacy")
	sig, err = priv.Sign(core.StakeSignMsgV2(core.StakeDeposit, pub, amount, legacy.TxHash, 0))
	must(err)
	extra, err = core.EncodeStakeExtraV2(core.StakeDeposit, pub, amount, sig, legacy.TxHash, 0, legacy.Blind)
	must(err)
	refused := []core.Transaction{{Version: core.TxVersionStake, Extra: extra}}
	if err := registry.ValidateBlockStakeTxs(refused, activation+1); err == nil ||
		!strings.Contains(err.Error(), "v2 deposits disabled") {
		t.Fatalf("legacy deposit: %v", err)
	}
	if _, err := registry.ApplyBlockStakeTxs(refused, activation+1); err == nil {
		t.Fatal("legacy deposit applied")
	}

	const offense = activation + 1
	parentHeader := core.BlockHeader{
		Height: offense - 1, PrevHash: crypto.HashStr("earlier-parent"),
		MerkleRoot: core.MerkleRoot(nil), Timestamp: 1_700_000_099, ValidatorPub: pub,
	}
	must(parentHeader.Sign(priv))
	parentHash := parentHeader.Hash()
	header := func(label string) core.BlockHeader {
		h := core.BlockHeader{
			Height: offense, PrevHash: parentHash,
			MerkleRoot: core.MerkleRoot(nil), Timestamp: 1_700_000_100 + int64(label[0]), ValidatorPub: pub,
		}
		must(h.Sign(priv))
		return h
	}
	first, second := header("a"), header("b")
	slashProof := core.SlashBlockProof{First: first, Second: second}
	authorityReplacementKey, authorityReplacement, err := crypto.GenerateValidatorKey()
	must(err)
	authorityFork := &core.ValidatorAuthorityFork{
		Version: 1, Genesis: genesis, Height: offense + 1, Parent: first.Hash(),
		Identity: pub, Replacement: authorityReplacement,
		RegistrySHA256: crypto.HashStr("deposit-penalty-authority-registry"),
	}
	authorityFork.Possession, err = authorityReplacementKey.Sign(authorityFork.Message())
	must(err)
	registry.SetSlashProofVerifier(func(p core.SlashBlockProof, height uint64) (core.VerifiedSlashBlockProof, error) {
		bodies := map[crypto.Hash32]core.Block{
			p.First.Hash():  {Header: p.First},
			p.Second.Hash(): {Header: p.Second},
		}
		checkpoint := crypto.HashStr("deposit-test-checkpoint")
		return core.VerifySlashBlockProof(p, core.SlashBlockContext{
			Genesis: genesis, ActivationHeight: activation, InclusionHeight: height,
			Retention: core.SlashBlockUntilCollateralReturn,
			Parent:    parentHeader, ParentHash: parentHash,
			CanonicalHash: p.First.Hash(), InclusionParentHash: p.First.Hash(),
			CheckpointHash: checkpoint, Committee: []crypto.ValidatorPubKey{pub},
			AuthorityFork: authorityFork,
			ValidateRetainedCollateral: func(crypto.Hash32, uint64, crypto.ValidatorPubKey, uint64) error {
				return nil
			},
			ValidateStateCheckpoint: func(checkpointHeight uint64, hash crypto.Hash32, gotActivation uint64) error {
				if checkpointHeight != activation-1 || hash != checkpoint || gotActivation != activation {
					return fmt.Errorf("wrong replay checkpoint")
				}
				return nil
			},
			ValidateCandidate: func(gotParent crypto.Hash32, h core.BlockHeader) error {
				candidate, ok := bodies[h.Hash()]
				if gotParent != parentHash || !ok || candidate.Header.Hash() != h.Hash() {
					return fmt.Errorf("candidate body mismatch")
				}
				return candidate.Validate()
			},
		})
	})
	slash, err := registry.BuildStakeSlashBaseSettlementFromProofV2(slashProof, offense+1)
	must(err)
	must(utxos.ApplyBlock(&core.Block{Header: core.BlockHeader{Height: offense + 1}, Txs: slash}))
	_, err = registry.ApplyBlockStakeTxs(slash, offense+1)
	must(err)

	key, err := owner.DepositPenaltyCollateralKey(deposit, genesis, pub, core.StakeCollateralMigrationLotV1{
		TxHash: ref, Amount: amount, Blind: deposit.Blind,
	})
	must(err)
	recovered, err := RecoverPenaltyRemainders([]PenaltyCollateralKey{key}, slash[0])
	must(err)
	want := amount - amount/core.ValidatorSlashingBasePenaltyQuotient
	if len(recovered) != 1 || recovered[0].Amount != want {
		t.Fatalf("recovered %+v, want %d", recovered, want)
	}
}

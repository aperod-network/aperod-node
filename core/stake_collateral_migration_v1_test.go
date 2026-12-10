package core

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func stakeCollateralMigrationFixture(t *testing.T) (StakeCollateralMigrationAuthorizationV1, crypto.ValidatorPrivKey, crypto.Point32, *Transaction) {
	t.Helper()
	validatorPriv, validatorPub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}

	const height = 5
	const amount = MinStakeNAPR + 123
	mint, err := BuildMintTx(crypto.AddressFromKeys(crypto.MainnetByte, owner), amount, height)
	if err != nil {
		t.Fatal(err)
	}
	blind, err := crypto.DeterministicMintBlindV2(owner.Spend.Public, amount, height)
	if err != nil {
		t.Fatal(err)
	}
	oneTimePrivate, err := crypto.AddScalars(owner.Spend.Private, crypto.ScalarFromUint64(height))
	if err != nil {
		t.Fatal(err)
	}
	auth := StakeCollateralMigrationAuthorizationV1{
		Genesis: crypto.HashStr("stake-collateral-migration-genesis"),
		PubKey:  validatorPub, Generation: 7, Nonce: 1, ExpiryHeight: 20,
		Lots: []StakeCollateralMigrationLotV1{{
			TxHash: mint.Hash(), OutputIndex: 0, Amount: amount, Blind: blind,
			RecoveryOneTimePub: recovery.Spend.Public,
		}},
	}
	keyImage, proof, err := crypto.ProveKeyImage(
		oneTimePrivate, mint.Outputs[0].OneTimePub,
		StakeCollateralMigrationOwnerContextV1(auth, auth.Lots[0]),
	)
	if err != nil {
		t.Fatal(err)
	}
	auth.Lots[0].OwnerKeyImage = keyImage
	auth.Lots[0].OwnerProof = proof
	signature, err := validatorPriv.Sign(StakeCollateralMigrationSignMsgV1(auth))
	if err != nil {
		t.Fatal(err)
	}
	auth.Signature = signature
	return auth, validatorPriv, mint.Outputs[0].OneTimePub, mint
}

func TestStakeCollateralMigrationV1RoundTripAndOwnerProofBinding(t *testing.T) {
	auth, _, oneTimePub, _ := stakeCollateralMigrationFixture(t)
	encoded, err := EncodeStakeCollateralMigrationExtraV1(auth)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeStakeCollateralMigrationExtraV1(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, auth) {
		t.Fatal("stake collateral migration changed during canonical encoding")
	}
	if err := crypto.VerifyKeyImageProof(
		oneTimePub, decoded.Lots[0].OwnerKeyImage,
		StakeCollateralMigrationOwnerContextV1(decoded, decoded.Lots[0]),
		decoded.Lots[0].OwnerProof,
	); err != nil {
		t.Fatalf("valid owner migration proof rejected: %v", err)
	}

	tampered := decoded
	tampered.Lots = append([]StakeCollateralMigrationLotV1(nil), decoded.Lots...)
	otherRecovery, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	tampered.Lots[0].RecoveryOneTimePub = otherRecovery.Spend.Public
	if err := crypto.VerifyKeyImageProof(
		oneTimePub, tampered.Lots[0].OwnerKeyImage,
		StakeCollateralMigrationOwnerContextV1(tampered, tampered.Lots[0]),
		tampered.Lots[0].OwnerProof,
	); err == nil {
		t.Fatal("owner proof did not bind the recovery spend key")
	}
	if auth.Signature == nil || len(auth.Signature) != 64 {
		t.Fatal("validator co-signature missing from migration fixture")
	}
	if !auth.PubKey.Verify(StakeCollateralMigrationSignMsgV1(auth), auth.Signature) {
		t.Fatal("validator co-signature did not verify")
	}
}

func TestStakeCollateralMigrationV1RejectsMalformedOrNoncanonicalLots(t *testing.T) {
	auth, _, _, _ := stakeCollateralMigrationFixture(t)
	encoded, err := EncodeStakeCollateralMigrationExtraV1(auth)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func([]byte) []byte{
		"truncated": func(b []byte) []byte { return b[:len(b)-1] },
		"wrong-version": func(b []byte) []byte {
			b = append([]byte(nil), b...)
			b[1] ^= 1
			return b
		},
		"zero-lot-count": func(b []byte) []byte {
			b = append([]byte(nil), b...)
			b[94] = 0
			b[93] = 0
			return b
		},
		"trailing-data": func(b []byte) []byte { return append(append([]byte(nil), b...), 0) },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeStakeCollateralMigrationExtraV1(mutate(encoded)); err == nil {
				t.Fatal("malformed migration payload accepted")
			}
		})
	}

	unsorted := auth
	unsorted.Lots = append([]StakeCollateralMigrationLotV1(nil), auth.Lots...)
	unsorted.Lots = append(unsorted.Lots, auth.Lots[0])
	if _, err := EncodeStakeCollateralMigrationExtraV1(unsorted); err == nil {
		t.Fatal("duplicate migration outpoint accepted")
	}
	tooMany := auth
	tooMany.Lots = make([]StakeCollateralMigrationLotV1, StakeCollateralMigrationMaxLotsV1+1)
	if _, err := EncodeStakeCollateralMigrationExtraV1(tooMany); err == nil {
		t.Fatal("over-limit migration lot count accepted")
	}
	invalidRecovery := auth
	invalidRecovery.Lots = append([]StakeCollateralMigrationLotV1(nil), auth.Lots...)
	invalidRecovery.Lots[0].RecoveryOneTimePub = crypto.Point32{}
	if _, err := EncodeStakeCollateralMigrationExtraV1(invalidRecovery); err == nil {
		t.Fatal("invalid recovery one-time key accepted")
	}
}

func TestStakeCollateralMigrationV1PersistsOwnerBoundRecoveryWithoutUnlocking(t *testing.T) {
	auth, validatorPriv, _, mint := stakeCollateralMigrationFixture(t)
	utxos := NewUTXOSet()
	if err := utxos.ApplyBlock(&Block{
		Header: BlockHeader{Height: 5},
		Txs:    []Transaction{*mint},
	}); err != nil {
		t.Fatal(err)
	}
	if err := utxos.MarkStaked(auth.Lots[0].TxHash, auth.Lots[0].OutputIndex); err != nil {
		t.Fatal(err)
	}
	// V4 stake deposits already mark this key image spent. The registry records
	// the same key image as stake provenance so migration can distinguish that
	// expected spend from an ordinary transfer.
	utxos.MarkSpent(auth.Lots[0].OwnerKeyImage)
	registry := NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	if err := registry.ConfigureStakeWithdrawalV2(auth.Genesis, 8); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureStakeCollateralMigrationV1(auth.Genesis, 10); err != nil {
		t.Fatal(err)
	}
	registry.validators[auth.PubKey.Hex()] = &ValidatorEntry{
		PubKey: auth.PubKey, StakeNAPR: auth.Lots[0].Amount, Status: ValidatorActive,
		StakeGeneration: auth.Generation, StakeDepositIndexComplete: true,
		CollateralLots: []StakeCollateralLot{{
			TxHash: auth.Lots[0].TxHash, OutputIndex: auth.Lots[0].OutputIndex,
			Amount: auth.Lots[0].Amount, Blind: auth.Lots[0].Blind, DepositHeight: 5,
			StakeKeyImage: auth.Lots[0].OwnerKeyImage,
		}},
	}
	extra, err := EncodeStakeCollateralMigrationExtraV1(auth)
	if err != nil {
		t.Fatal(err)
	}
	tx := Transaction{Version: TxVersionStake, Extra: extra}
	if err := tx.Validate(); err != nil {
		t.Fatalf("valid migration transaction rejected: %v", err)
	}
	if err := registry.ValidateBlockStakeTxs([]Transaction{tx}, 12); err != nil {
		t.Fatalf("valid migration rejected by block validation: %v", err)
	}
	mempoolConfig := DefaultMempoolConfig()
	mempoolConfig.CurrentHeight = func() uint64 { return 11 }
	mempoolConfig.StakeAdmissionCheck = func(candidate Transaction, height uint64) error {
		return registry.ValidateBlockStakeTxs([]Transaction{candidate}, height)
	}
	pool := NewMempool(mempoolConfig)
	if err := pool.Add(tx); err != nil {
		t.Fatalf("mempool rejected valid owner-authorized migration: %v", err)
	}
	if registry.validators[auth.PubKey.Hex()].CollateralLots[0].MigrationVersion != 0 {
		t.Fatal("dry-run validation mutated live collateral state")
	}

	rollback, err := registry.ApplyBlockStakeTxs([]Transaction{tx}, 12)
	if err != nil {
		t.Fatalf("valid migration not applied: %v", err)
	}
	migrated := registry.validators[auth.PubKey.Hex()]
	lot := migrated.CollateralLots[0]
	if lot.MigrationVersion != 1 || lot.MigrationHeight != 12 ||
		lot.RecoveryOneTimePub != auth.Lots[0].RecoveryOneTimePub ||
		lot.OwnerKeyImage != auth.Lots[0].OwnerKeyImage ||
		migrated.StakeMigrationNonce != auth.Nonce {
		t.Fatal("owner-authorized recovery data was not persisted exactly")
	}
	if utxos.Get(auth.Lots[0].TxHash, auth.Lots[0].OutputIndex) != nil ||
		utxos.GetStaked(auth.Lots[0].TxHash, auth.Lots[0].OutputIndex) == nil {
		t.Fatal("migration made collateral spendable or removed its staked backing")
	}
	snapshotJSON, err := json.Marshal(registry.TakeSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	var restoredSnapshot RegistrySnapshot
	if err := json.Unmarshal(snapshotJSON, &restoredSnapshot); err != nil {
		t.Fatal(err)
	}
	durable := NewValidatorRegistry()
	durable.RestoreFromSnapshot(restoredSnapshot)
	durableEntry, ok := durable.GetEntry(auth.PubKey)
	if !ok || durableEntry.StakeMigrationNonce != auth.Nonce ||
		durableEntry.CollateralLots[0].RecoveryOneTimePub != auth.Lots[0].RecoveryOneTimePub ||
		durableEntry.CollateralLots[0].OwnerProof != auth.Lots[0].OwnerProof {
		t.Fatal("durable registry snapshot lost owner-authorized migration state")
	}
	rollback()
	if restored := registry.validators[auth.PubKey.Hex()]; restored.StakeMigrationNonce != 0 ||
		restored.CollateralLots[0].MigrationVersion != 0 {
		t.Fatal("block rollback did not restore pre-migration state")
	}

	replay := NewValidatorRegistry()
	replay.SetUTXOSet(utxos)
	if err := replay.ConfigureStakeWithdrawalV2(auth.Genesis, 8); err != nil {
		t.Fatal(err)
	}
	if err := replay.ConfigureStakeCollateralMigrationV1(auth.Genesis, 10); err != nil {
		t.Fatal(err)
	}
	replay.validators[auth.PubKey.Hex()] = cloneValidatorEntry(registry.validators[auth.PubKey.Hex()])
	if err := replay.ReplayBlockStakeTxs([]Transaction{tx}, 12); err != nil {
		t.Fatalf("committed migration failed replay: %v", err)
	}
	if got := replay.validators[auth.PubKey.Hex()].CollateralLots[0]; got.MigrationVersion != 1 ||
		got.RecoveryOneTimePub != auth.Lots[0].RecoveryOneTimePub {
		t.Fatal("replay did not restore owner-authorized recovery metadata")
	}

	tampered := auth
	tampered.Lots = append([]StakeCollateralMigrationLotV1(nil), auth.Lots...)
	tampered.Nonce++
	tampered.Signature, err = validatorPriv.Sign(StakeCollateralMigrationSignMsgV1(tampered))
	if err != nil {
		t.Fatal(err)
	}
	tamperedExtra, err := EncodeStakeCollateralMigrationExtraV1(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.ProcessStakeTx(Transaction{Version: TxVersionStake, Extra: tamperedExtra}, 12); err == nil {
		t.Fatal("migration accepted a recovery key not authorized by the owner proof")
	}
}

func TestStakeCollateralMigrationV1RejectsValueMovementAndUnconfiguredUse(t *testing.T) {
	auth, _, _, _ := stakeCollateralMigrationFixture(t)
	extra, err := EncodeStakeCollateralMigrationExtraV1(auth)
	if err != nil {
		t.Fatal(err)
	}
	withOutput := Transaction{Version: TxVersionStake, Extra: extra, Outputs: []Output{{}}}
	if err := withOutput.Validate(); err == nil {
		t.Fatal("migration transaction with an output accepted")
	}
	withInput := Transaction{Version: TxVersionStake, Extra: extra, Inputs: []RingInput{{}}}
	if err := withInput.Validate(); err == nil {
		t.Fatal("migration transaction with an input accepted")
	}
	registry := NewValidatorRegistry()
	if err := registry.ValidateBlockStakeTxs([]Transaction{{Version: TxVersionStake, Extra: extra}}, 12); err == nil {
		t.Fatal("unconfigured migration accepted")
	}
}

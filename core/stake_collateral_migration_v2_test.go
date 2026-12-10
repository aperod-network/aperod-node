package core

import (
	"reflect"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func stakeCollateralMigrationV2Fixture(t *testing.T) (
	StakeCollateralMigrationAuthorizationV2,
	crypto.ValidatorPrivKey,
	crypto.Scalar32,
	crypto.Point32,
	*Transaction,
) {
	t.Helper()
	validatorPriv, validatorPub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := crypto.GenerateWalletKeys()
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
	auth := StakeCollateralMigrationAuthorizationV2{
		Genesis: crypto.HashStr("stake-collateral-migration-v2-genesis"),
		PubKey:  validatorPub, Generation: 7, Nonce: 1, ExpiryHeight: 20,
		Lots: []StakeCollateralMigrationLotV1{{
			TxHash: mint.Hash(), OutputIndex: 0, Amount: amount, Blind: blind,
		}},
	}
	auth.Lots[0].RecoveryOneTimePub, err = StakeCollateralRecoveryPublicV2(
		mint.Outputs[0].OneTimePub, auth, auth.Lots[0],
	)
	if err != nil {
		t.Fatal(err)
	}
	keyImage, proof, err := crypto.ProveKeyImage(
		oneTimePrivate, mint.Outputs[0].OneTimePub,
		StakeCollateralMigrationOwnerContextV2(auth, auth.Lots[0]),
	)
	if err != nil {
		t.Fatal(err)
	}
	auth.Lots[0].OwnerKeyImage = keyImage
	auth.Lots[0].OwnerProof = proof
	auth.Signature, err = validatorPriv.Sign(StakeCollateralMigrationSignMsgV2(auth))
	if err != nil {
		t.Fatal(err)
	}
	return auth, validatorPriv, oneTimePrivate, mint.Outputs[0].OneTimePub, mint
}

func TestStakeCollateralMigrationV2DerivesOwnerSpendableRecoveryKey(t *testing.T) {
	auth, validatorPriv, sourcePrivate, sourcePublic, mint := stakeCollateralMigrationV2Fixture(t)
	encoded, err := EncodeStakeCollateralMigrationExtraV2(auth)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeStakeCollateralMigrationExtraV2(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, auth) {
		t.Fatal("V2 migration changed during canonical encoding")
	}
	for name, mutate := range map[string]func([]byte) []byte{
		"wrong-version": func(b []byte) []byte {
			b = append([]byte(nil), b...)
			b[0] = byte(StakeCollateralMigrationActionV1)
			return b
		},
		"wrong-magic": func(b []byte) []byte {
			b = append([]byte(nil), b...)
			b[4] ^= 1
			return b
		},
		"truncated": func(b []byte) []byte { return b[:len(b)-1] },
		"trailing-data": func(b []byte) []byte {
			return append(append([]byte(nil), b...), 0)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeStakeCollateralMigrationExtraV2(mutate(encoded)); err == nil {
				t.Fatal("malformed V2 migration accepted")
			}
		})
	}
	if _, err := StakeCollateralRecoveryTweakV2(decoded, decoded.Lots[0]); err != nil {
		t.Fatalf("valid migration produced an invalid recovery tweak: %v", err)
	}
	if err := crypto.VerifyKeyImageProof(
		sourcePublic, decoded.Lots[0].OwnerKeyImage,
		StakeCollateralMigrationOwnerContextV2(decoded, decoded.Lots[0]),
		decoded.Lots[0].OwnerProof,
	); err != nil {
		t.Fatalf("valid owner proof rejected: %v", err)
	}

	recoveryPrivate, err := StakeCollateralRecoveryPrivateV2(sourcePrivate, decoded, decoded.Lots[0])
	if err != nil {
		t.Fatalf("wallet could not rederive recovery private key: %v", err)
	}
	recoveryPublic, err := crypto.PublicKeyFromPrivate(recoveryPrivate)
	if err != nil || recoveryPublic != decoded.Lots[0].RecoveryOneTimePub {
		t.Fatalf("rederived private key does not control recovery output: %v", err)
	}

	// A valid owner proof and validator co-signature cannot authorize an
	// arbitrary, unrelated recovery key in V2.
	tampered := decoded
	tampered.Lots = append([]StakeCollateralMigrationLotV1(nil), decoded.Lots...)
	unrelated, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	tampered.Lots[0].RecoveryOneTimePub = unrelated.Spend.Public
	tampered.Lots[0].OwnerKeyImage, tampered.Lots[0].OwnerProof, err = crypto.ProveKeyImage(
		sourcePrivate, sourcePublic,
		StakeCollateralMigrationOwnerContextV2(tampered, tampered.Lots[0]),
	)
	if err != nil {
		t.Fatal(err)
	}
	tampered.Signature, err = validatorPriv.Sign(StakeCollateralMigrationSignMsgV2(tampered))
	if err != nil {
		t.Fatal(err)
	}
	tamperedExtra, err := EncodeStakeCollateralMigrationExtraV2(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeStakeCollateralMigrationExtraV2(tamperedExtra); err != nil {
		t.Fatalf("well-formed but unrelated key should reach consensus derivation checks: %v", err)
	}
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
	utxos.MarkSpent(auth.Lots[0].OwnerKeyImage)
	registry := NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	registry.validators[auth.PubKey.Hex()] = &ValidatorEntry{
		PubKey: auth.PubKey, StakeNAPR: auth.Lots[0].Amount, Status: ValidatorActive,
		StakeGeneration: auth.Generation, StakeDepositIndexComplete: true,
		CollateralLots: []StakeCollateralLot{{
			TxHash: auth.Lots[0].TxHash, OutputIndex: auth.Lots[0].OutputIndex,
			Amount: auth.Lots[0].Amount, Blind: auth.Lots[0].Blind, DepositHeight: 5,
			StakeKeyImage: auth.Lots[0].OwnerKeyImage,
		}},
	}
	if err := registry.ConfigureStakeWithdrawalV2(auth.Genesis, 8); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureStakeCollateralMigrationV1(auth.Genesis, 10); err != nil {
		t.Fatal(err)
	}
	tamperedTx := Transaction{Version: TxVersionStake, Extra: tamperedExtra}
	if err := registry.ValidateBlockStakeTxs([]Transaction{tamperedTx}, 12); err == nil {
		t.Fatal("consensus accepted an arbitrary recovery key despite valid owner proof and validator co-signature")
	}
}

func TestStakeCollateralMigrationV2RegistryReplayAndRollback(t *testing.T) {
	auth, _, _, _, mint := stakeCollateralMigrationV2Fixture(t)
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
	utxos.MarkSpent(auth.Lots[0].OwnerKeyImage)
	registry := NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	entry := &ValidatorEntry{
		PubKey: auth.PubKey, StakeNAPR: auth.Lots[0].Amount, Status: ValidatorActive,
		StakeGeneration: auth.Generation, StakeDepositIndexComplete: true,
		CollateralLots: []StakeCollateralLot{{
			TxHash: auth.Lots[0].TxHash, OutputIndex: auth.Lots[0].OutputIndex,
			Amount: auth.Lots[0].Amount, Blind: auth.Lots[0].Blind, DepositHeight: 5,
		}},
	}
	registry.validators[auth.PubKey.Hex()] = cloneValidatorEntry(entry)
	if err := registry.ConfigureStakeWithdrawalV2(auth.Genesis, 8); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureStakeCollateralMigrationV1(auth.Genesis, 10); err != nil {
		t.Fatal(err)
	}
	extra, err := EncodeStakeCollateralMigrationExtraV2(auth)
	if err != nil {
		t.Fatal(err)
	}
	tx := Transaction{Version: TxVersionStake, Extra: extra}
	if err := tx.Validate(); err != nil {
		t.Fatalf("valid V2 migration transaction rejected: %v", err)
	}
	if err := registry.ValidateBlockStakeTxs([]Transaction{tx}, 12); err == nil {
		t.Fatal("migration accepted a spent key image without matching stake-deposit provenance")
	}
	registry.validators[auth.PubKey.Hex()].CollateralLots[0].StakeKeyImage = auth.Lots[0].OwnerKeyImage
	withOutput := tx
	withOutput.Outputs = []Output{{}}
	if err := withOutput.Validate(); err == nil {
		t.Fatal("zero-value migration was allowed to create an output")
	}
	if err := registry.ValidateBlockStakeTxs([]Transaction{tx}, 12); err != nil {
		t.Fatalf("valid V2 migration rejected in block preflight: %v", err)
	}
	mempoolConfig := DefaultMempoolConfig()
	mempoolConfig.CurrentHeight = func() uint64 { return 11 }
	mempoolConfig.StakeAdmissionCheck = func(candidate Transaction, height uint64) error {
		return registry.ValidateBlockStakeTxs([]Transaction{candidate}, height)
	}
	pool := NewMempool(mempoolConfig)
	if err := pool.Add(tx); err != nil {
		t.Fatalf("mempool rejected valid V2 owner-authorized migration: %v", err)
	}
	rollback, err := registry.ApplyBlockStakeTxs([]Transaction{tx}, 12)
	if err != nil {
		t.Fatalf("valid V2 migration application failed: %v", err)
	}
	migrated, ok := registry.GetEntry(auth.PubKey)
	if !ok || migrated.StakeMigrationNonce != auth.Nonce ||
		migrated.CollateralLots[0].MigrationVersion != 2 ||
		migrated.CollateralLots[0].RecoveryOneTimePub != auth.Lots[0].RecoveryOneTimePub {
		t.Fatal("registry did not retain the V2 derived recovery key")
	}
	if utxos.GetStaked(auth.Lots[0].TxHash, auth.Lots[0].OutputIndex) == nil {
		t.Fatal("migration unexpectedly unlocked collateral")
	}

	rollback()
	restored, ok := registry.GetEntry(auth.PubKey)
	if !ok || restored.StakeMigrationNonce != 0 || restored.CollateralLots[0].MigrationVersion != 0 {
		t.Fatal("block rollback did not restore pre-migration registry state")
	}
	if err := registry.ReplayBlockStakeTxs([]Transaction{tx}, 12); err != nil {
		t.Fatalf("committed V2 migration failed replay: %v", err)
	}
	replayed, ok := registry.GetEntry(auth.PubKey)
	if !ok || replayed.CollateralLots[0].MigrationVersion != 2 ||
		replayed.CollateralLots[0].RecoveryOneTimePub != auth.Lots[0].RecoveryOneTimePub {
		t.Fatal("replay did not restore V2 recovery metadata")
	}
}

func TestStakeSlashOutputKeyIsUniqueAndOwnerSpendable(t *testing.T) {
	auth, _, sourcePrivate, _, _ := stakeCollateralMigrationV2Fixture(t)
	lot := auth.Lots[0]
	recoveryPrivate, err := StakeCollateralRecoveryPrivateV2(sourcePrivate, auth, lot)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(recoveryPrivate[:])

	eventID, err := SlashBlockEventID(auth.Genesis, 91, auth.PubKey)
	if err != nil {
		t.Fatal(err)
	}
	outputPrivate, err := StakeCollateralSlashOutputPrivateV2(
		recoveryPrivate, eventID, lot.TxHash, lot.OutputIndex,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(outputPrivate[:])
	outputPublic, err := StakeCollateralSlashOutputPublicV2(
		lot.RecoveryOneTimePub, eventID, lot.TxHash, lot.OutputIndex,
	)
	if err != nil {
		t.Fatal(err)
	}
	fromPrivate, err := crypto.PublicKeyFromPrivate(outputPrivate)
	if err != nil || fromPrivate != outputPublic {
		t.Fatalf("owner-derived slash output key does not match public derivation: %v", err)
	}

	retryPrivate, err := StakeCollateralSlashOutputPrivateV2(
		recoveryPrivate, eventID, lot.TxHash, lot.OutputIndex,
	)
	if err != nil {
		t.Fatal(err)
	}
	if retryPrivate != outputPrivate {
		crypto.ZeroBytes(retryPrivate[:])
		t.Fatal("retry changed the deterministic output private key")
	}
	crypto.ZeroBytes(retryPrivate[:])

	otherEvent, err := SlashBlockEventID(auth.Genesis, 92, auth.PubKey)
	if err != nil {
		t.Fatal(err)
	}
	otherEventPublic, err := StakeCollateralSlashOutputPublicV2(
		lot.RecoveryOneTimePub, otherEvent, lot.TxHash, lot.OutputIndex,
	)
	if err != nil || otherEventPublic == outputPublic {
		t.Fatalf("distinct offense reused a slash output public key: %v", err)
	}
	otherOutpoint := crypto.HashStr("another-collateral-lot")
	otherLotPublic, err := StakeCollateralSlashOutputPublicV2(
		lot.RecoveryOneTimePub, eventID, otherOutpoint, lot.OutputIndex,
	)
	if err != nil || otherLotPublic == outputPublic {
		t.Fatalf("distinct collateral reused a slash output public key: %v", err)
	}
	if _, err := StakeCollateralSlashOutputTweakV1(
		crypto.Hash32{}, lot.TxHash, lot.OutputIndex,
	); err == nil {
		t.Fatal("zero slash event id was accepted")
	}
}

func TestStakeCollateralMigrationV2AllowsExitedButStillRetainedCollateral(t *testing.T) {
	auth, _, _, _, mint := stakeCollateralMigrationV2Fixture(t)
	auth.Signature = nil // owner proof is sufficient; a validator may be offline after exit.
	utxos := NewUTXOSet()
	if err := utxos.ApplyBlock(&Block{
		Header: BlockHeader{Height: 5},
		Txs:    []Transaction{*mint},
	}); err != nil {
		t.Fatal(err)
	}
	lot := auth.Lots[0]
	if err := utxos.MarkStaked(lot.TxHash, lot.OutputIndex); err != nil {
		t.Fatal(err)
	}
	utxos.MarkSpent(lot.OwnerKeyImage)

	registry := NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	registry.validators[auth.PubKey.Hex()] = &ValidatorEntry{
		PubKey: auth.PubKey, Status: ValidatorExited,
		StakeGeneration: auth.Generation, StakeDepositIndexComplete: true,
		CollateralLots: []StakeCollateralLot{{
			TxHash: lot.TxHash, OutputIndex: lot.OutputIndex,
			Amount: lot.Amount, Blind: lot.Blind, DepositHeight: 5,
			StakeKeyImage: lot.OwnerKeyImage,
		}},
	}
	if err := registry.ConfigureStakeWithdrawalV2(auth.Genesis, 8); err != nil {
		t.Fatal(err)
	}
	if err := registry.ConfigureStakeCollateralMigrationV1(auth.Genesis, 10); err != nil {
		t.Fatal(err)
	}
	extra, err := EncodeStakeCollateralMigrationExtraV2(auth)
	if err != nil {
		t.Fatal(err)
	}
	tx := Transaction{Version: TxVersionStake, Extra: extra}
	if err := registry.ValidateBlockStakeTxs([]Transaction{tx}, 12); err != nil {
		t.Fatalf("retained exited collateral could not be owner-migrated: %v", err)
	}
	if err := registry.ReplayBlockStakeTxs([]Transaction{tx}, 12); err != nil {
		t.Fatalf("retained exited migration failed replay: %v", err)
	}
	entry, ok := registry.GetEntry(auth.PubKey)
	if !ok || entry.Status != ValidatorExited || entry.CollateralLots[0].MigrationVersion != 2 {
		t.Fatal("migration changed exited status or failed to retain recovery metadata")
	}
	parent := crypto.HashStr("exited-retained-parent")
	state, err := NewRetainedSlashCollateralState(
		auth.Genesis, parent, 11, &entry, utxos.TakeSnapshot(),
	)
	if err != nil {
		t.Fatalf("exited but still staked collateral was not slashable: %v", err)
	}
	if err := state.ValidateRetainedCollateral(parent, 11, auth.PubKey, 5); err != nil {
		t.Fatalf("offense could not be validated while collateral remains staked: %v", err)
	}

	activeOnly := NewUTXOSet()
	if err := activeOnly.ApplyBlock(&Block{
		Header: BlockHeader{Height: 5},
		Txs:    []Transaction{*mint},
	}); err != nil {
		t.Fatal(err)
	}
	activeRegistry := NewValidatorRegistry()
	activeRegistry.SetUTXOSet(activeOnly)
	activeRegistry.validators[auth.PubKey.Hex()] = &ValidatorEntry{
		PubKey: auth.PubKey, Status: ValidatorExited,
		StakeGeneration: auth.Generation, StakeDepositIndexComplete: true,
		CollateralLots: []StakeCollateralLot{{
			TxHash: lot.TxHash, OutputIndex: lot.OutputIndex,
			Amount: lot.Amount, Blind: lot.Blind, DepositHeight: 5,
			StakeKeyImage: lot.OwnerKeyImage,
		}},
	}
	if err := activeRegistry.ConfigureStakeWithdrawalV2(auth.Genesis, 8); err != nil {
		t.Fatal(err)
	}
	if err := activeRegistry.ConfigureStakeCollateralMigrationV1(auth.Genesis, 10); err != nil {
		t.Fatal(err)
	}
	if err := activeRegistry.ValidateBlockStakeTxs([]Transaction{tx}, 12); err == nil {
		t.Fatal("exited migration accepted collateral that was active rather than staked")
	}
}

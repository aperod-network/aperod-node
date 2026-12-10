package wallet

import (
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func TestDeriveStakeCollateralRecoveryPrivateV2FromScannedOutput(t *testing.T) {
	keys, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	const height = 19
	const amount = core.MinStakeNAPR + 31
	stealth, err := crypto.CreateStealthOutput(keys.Spend.Public, keys.View.Public)
	if err != nil {
		t.Fatal(err)
	}
	blind := crypto.BlindFactor(crypto.ScalarFromUint64(31))
	commitment, err := crypto.Commit(amount, blind)
	if err != nil {
		t.Fatal(err)
	}
	tx := core.Transaction{Version: core.TxVersionBase, Outputs: []core.Output{{
		OneTimePub: stealth.OneTimePub, TxPubKey: stealth.TxPubKey,
		AmountCommit: commitment, EncAmount: core.EncryptAmount(amount, &stealth.HsScalar),
	}}}
	block := &core.Block{Header: core.BlockHeader{Height: height}, Txs: []core.Transaction{tx}}
	scanner := NewScannerFromKeysWithSpendKey(
		keys.Spend.Private, keys.View.Private, keys.Spend.Public, keys.View.Public, crypto.MainnetByte,
	)
	owned, err := scanner.ScanBlockVerified(block)
	if err != nil || len(owned) != 1 {
		t.Fatalf("ScanBlockVerified returned %d outputs and error %v", len(owned), err)
	}
	validatorPriv, validatorPub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	auth := core.StakeCollateralMigrationAuthorizationV2{
		Genesis:    crypto.HashStr("wallet-stake-recovery-v2"),
		PubKey:     validatorPub,
		Generation: 3, Nonce: 1, ExpiryHeight: height + 10,
	}
	lot := core.StakeCollateralMigrationLotV1{
		TxHash: tx.Hash(), OutputIndex: 0, Amount: amount, Blind: blind,
	}
	dk := &DerivedKeys{Keys: keys}
	auth, recoveryPrivate, err := dk.AuthorizeStakeCollateralMigrationV2(owned[0], auth, lot)
	if err != nil {
		t.Fatalf("owner could not authorize recovery migration: %v", err)
	}
	encoded, err := core.EncodeStakeCollateralMigrationExtraV2(auth)
	if err != nil {
		t.Fatal(err)
	}
	migrationTx := core.Transaction{Version: core.TxVersionStake, Extra: encoded}
	if err := migrationTx.Validate(); err != nil {
		t.Fatalf("owner-authorized migration is not a valid transaction: %v", err)
	}
	lot = auth.Lots[0]
	if err := crypto.VerifyKeyImageProof(
		owned[0].OneTimePub, lot.OwnerKeyImage,
		core.StakeCollateralMigrationOwnerContextV2(auth, lot), lot.OwnerProof,
	); err != nil {
		t.Fatalf("owner proof did not verify: %v", err)
	}
	defer crypto.ZeroBytes(recoveryPrivate[:])
	rederivedPrivate, err := dk.DeriveStakeCollateralRecoveryPrivateV2(owned[0], auth, lot)
	if err != nil {
		t.Fatalf("wallet could not rederive recovery key: %v", err)
	}
	if rederivedPrivate != recoveryPrivate {
		crypto.ZeroBytes(rederivedPrivate[:])
		t.Fatal("rederived recovery key differs from authorization key")
	}
	crypto.ZeroBytes(rederivedPrivate[:])
	recoveryPublic, err := crypto.PublicKeyFromPrivate(recoveryPrivate)
	if err != nil || recoveryPublic != lot.RecoveryOneTimePub {
		t.Fatalf("recovery private key does not control the authorized output: %v", err)
	}
	signedAuth := auth
	signedAuth.Signature, err = validatorPriv.Sign(core.StakeCollateralMigrationSignMsgV2(auth))
	if err != nil {
		t.Fatal(err)
	}
	badSignature := signedAuth
	badSignature.Signature = append([]byte(nil), signedAuth.Signature...)
	badSignature.Signature[0] ^= 1
	if _, err := dk.DeriveStakeCollateralRecoveryPrivateV2(owned[0], badSignature, lot); err == nil {
		t.Fatal("wallet accepted an invalid validator co-signature")
	}
	badProof := auth
	badProof.Lots = append([]core.StakeCollateralMigrationLotV1(nil), auth.Lots...)
	badProof.Lots[0].OwnerProof.Response[0] ^= 1
	badProof.Signature, err = validatorPriv.Sign(core.StakeCollateralMigrationSignMsgV2(badProof))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dk.DeriveStakeCollateralRecoveryPrivateV2(
		owned[0], badProof, badProof.Lots[0],
	); err == nil {
		t.Fatal("wallet accepted an invalid owner proof")
	}

	wrongWallet, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&DerivedKeys{Keys: wrongWallet}).DeriveStakeCollateralRecoveryPrivateV2(owned[0], auth, lot); err == nil {
		t.Fatal("unrelated wallet derived the recovery key")
	}
	wrongLot := lot
	wrongLot.Amount++
	if _, err := dk.DeriveStakeCollateralRecoveryPrivateV2(owned[0], auth, wrongLot); err == nil {
		t.Fatal("mismatched lot amount was accepted")
	}
}

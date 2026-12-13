package core

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestLPoDRecoveryMempoolActivationAndPrivilegedParity(t *testing.T) {
	action, owner, _, _ := beneficiaryAdmissionFixture(t)
	action.Action, action.Nonce = LPoDWithdraw, 1
	tx, err := BuildLPoDRecoveryTx(action, action.Beneficiary, owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, privileged := range []bool{false, true} {
		for _, current := range []uint64{98, 99} {
			for _, activation := range []uint64{0, 100} {
				t.Run(fmt.Sprintf("privileged=%v/current=%d/activation=%d", privileged, current, activation), func(t *testing.T) {
					v := NewTxVerifier(nil)
					v.SetLPoDBeneficiaryActivationHeight(1, "mainnet")
					v.SetLPoDRecoveryActivationHeight(activation, "mainnet")
					cfg := DefaultMempoolConfig()
					cfg.Network, cfg.Verifier = "mainnet", v
					cfg.CurrentHeight = func() uint64 { return current }
					pool := NewMempool(cfg)
					var err error
					if privileged {
						err = pool.AddPrivileged(*tx)
					} else {
						err = pool.Add(*tx)
					}
					wantAccepted := activation > 0 && current+1 >= activation
					if (err == nil) != wantAccepted {
						t.Fatalf("admission mismatch, accepted=%v error=%v", wantAccepted, err)
					}
				})
			}
		}
	}
}

func TestLPoDRecoveryOwnerNetworkAndActivation(t *testing.T) {
	action, owner, _, _ := beneficiaryAdmissionFixture(t)
	recipient := action.Beneficiary
	action.Action, action.Nonce = LPoDWithdraw, 1
	action.Beneficiary = crypto.EncodeAddress(crypto.MainnetByte, action.Owner, crypto.Point32{1})
	tx, err := BuildLPoDRecoveryTx(action, recipient, owner)
	if err != nil {
		t.Fatal(err)
	}
	if tx.IsCoinbase() || !tx.IsLPoDPosition() {
		t.Fatal("recovery was classified as issuance")
	}
	v := NewTxVerifier(nil)
	if err := v.VerifyTxAtHeight(tx, 100); err == nil {
		t.Fatal("disabled recovery accepted")
	}
	if err := v.VerifyBlock(&Block{Header: BlockHeader{Height: 100}, Txs: []Transaction{*tx}}); err == nil {
		t.Fatal("disabled recovery accepted through block verification")
	}
	v.SetLPoDBeneficiaryActivationHeight(100, "mainnet")
	if err := v.VerifyTxAtHeight(tx, 100); err == nil {
		t.Fatal("beneficiary validation implicitly activated a new wire format")
	}
	v.SetLPoDRecoveryActivationHeight(100, "mainnet")
	for _, height := range []uint64{0, 99} {
		if err := v.VerifyTxAtHeight(tx, height); err == nil {
			t.Fatalf("premature recovery accepted at %d", height)
		}
	}
	if err := v.VerifyTxAtHeight(tx, 100); err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyBlock(&Block{Header: BlockHeader{Height: 100}, Txs: []Transaction{*tx}}); err != nil {
		t.Fatal(err)
	}
	v.SetLPoDBeneficiaryActivationHeight(100, "testnet")
	v.SetLPoDRecoveryActivationHeight(100, "testnet")
	if err := v.VerifyTxAtHeight(tx, 100); err == nil {
		t.Fatal("wrong network accepted")
	}
	if _, err := BuildLPoDRecoveryTx(action, recipient, crypto.ScalarFromUint64(123)); err == nil {
		t.Fatal("wrong signing owner accepted")
	}
	for _, network := range []crypto.NetworkByte{crypto.TestnetByte, crypto.DevnetByte} {
		_, spend, view, err := crypto.DecodeAddress(recipient)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := BuildLPoDRecoveryTx(action, crypto.EncodeAddress(network, spend, view), owner); err == nil {
			t.Fatal("cross-network recipient accepted")
		}
	}
	foreign, _, _, _ := beneficiaryAdmissionFixture(t)
	if _, err := BuildLPoDRecoveryTx(action, foreign.Beneficiary, owner); err == nil {
		t.Fatal("another spend owner accepted")
	}
	action.WithdrawAmount = 1
	if _, err := BuildLPoDRecoveryTx(action, recipient, owner); err == nil {
		t.Fatal("partial recovery accepted")
	}
}

func TestLPoDRecoveryProofAndVersionBinding(t *testing.T) {
	action, owner, _, _ := beneficiaryAdmissionFixture(t)
	recipient := action.Beneficiary
	action.Action, action.Nonce = LPoDWithdraw, 1
	tx, err := BuildLPoDRecoveryTx(action, recipient, owner)
	if err != nil {
		t.Fatal(err)
	}
	original, err := json.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Transaction){
		func(tx *Transaction) { tx.Version = TxVersionLPoDPosition },
		func(tx *Transaction) { tx.Signatures[0].SS[0][0] ^= 1 },
		func(tx *Transaction) { tx.Outputs = []Output{{}} },
		func(tx *Transaction) { tx.Fee = 1 },
		func(tx *Transaction) { tx.Extra = append(tx.Extra, ' ') },
		func(tx *Transaction) {
			a, err := DecodeLPoDRecoveryExtra(tx.Extra)
			if err != nil {
				t.Fatal(err)
			}
			a.Withdrawal.Nonce++
			tx.Extra, err = json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
		},
	} {
		var changed Transaction
		if err := json.Unmarshal(original, &changed); err != nil {
			t.Fatal(err)
		}
		mutate(&changed)
		if _, err := changed.LPoDPositionAction(); err == nil {
			t.Fatal("mutated recovery authorization accepted")
		}
	}
}

func TestDecodeLPoDRecoveryExtraRejectsConflictingCaseVariants(t *testing.T) {
	action, _, _, _ := beneficiaryAdmissionFixture(t)
	action.Action, action.Nonce = LPoDWithdraw, 1
	auth := LPoDRecoveryAuthorization{
		Withdrawal:  action,
		Beneficiary: action.Beneficiary,
	}
	canonical, err := json.Marshal(auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeLPoDRecoveryExtra(canonical); err != nil {
		t.Fatalf("canonical recovery authorization rejected: %v", err)
	}

	_, spend, _, err := crypto.DecodeAddress(action.Beneficiary)
	if err != nil {
		t.Fatal(err)
	}
	otherView, err := crypto.PublicKeyFromPrivate(crypto.ScalarFromUint64(31))
	if err != nil {
		t.Fatal(err)
	}
	otherBeneficiary := crypto.EncodeAddress(crypto.MainnetByte, spend, otherView)

	tests := []struct {
		name string
		raw  string
	}{
		{
			name: "nested Action conflicts with action",
			raw: strings.Replace(
				string(canonical),
				`"Action":2`,
				`"action":1,"Action":2`,
				1,
			),
		},
		{
			name: "outer Beneficiary conflicts with beneficiary",
			raw: strings.Replace(
				string(canonical),
				`},"beneficiary":`,
				`},"Beneficiary":"`+string(otherBeneficiary)+`","beneficiary":`,
				1,
			),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.raw == string(canonical) {
				t.Fatal("test mutation did not match canonical JSON")
			}
			if _, err := DecodeLPoDRecoveryExtra([]byte(tc.raw)); err == nil {
				t.Fatal("conflicting case-variant fields were accepted")
			}
		})
	}
}

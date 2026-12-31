package core

import (
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestVerifySlashHeaderProofRejectsForeignContext(t *testing.T) {
	priv, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	_, outsider, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	parent := crypto.HashStr("parent")
	sign := func(height uint64, label string) BlockHeader {
		h := BlockHeader{
			Version: WitnessHeaderVersion, Height: height, PrevHash: parent, Round: 3,
			MerkleRoot: crypto.HashStr(label), ValidatorPub: pub,
		}
		if err := h.Sign(priv); err != nil {
			t.Fatal(err)
		}
		return h
	}
	proof := SlashBlockProof{First: sign(100, "a"), Second: sign(100, "b")}
	valid := SlashHeaderContext{
		Genesis: crypto.HashStr("genesis"), ActivationHeight: 100, InclusionHeight: 101,
		ParentHash: parent, InclusionParentHash: crypto.HashStr("tip"),
		Committee: []crypto.ValidatorPubKey{pub},
	}
	first, err := VerifySlashHeaderProof(proof, valid)
	if err != nil {
		t.Fatal(err)
	}
	if first.FullBodiesVerified() {
		t.Fatal("header-only proof authorized full-body validation")
	}
	if txs, err := BuildStakeSlashBaseSettlementTxsV2(first, nil, nil); err == nil || len(txs) != 0 {
		t.Fatal("header-only proof built a monetary settlement")
	}
	var noCollateral *RetainedSlashCollateralState
	if preview, err := noCollateral.PreviewSlash(first); err == nil ||
		preview != (RetainedStakeSlashPreview{}) {
		t.Fatal("header-only proof produced a slash preview")
	}
	want := first.Evidence().First
	reversed, err := VerifySlashHeaderProof(SlashBlockProof{First: proof.Second, Second: proof.First}, valid)
	if err != nil || reversed.EventID() != first.EventID() {
		t.Fatalf("pair order changed the offense: %v", err)
	}
	got := reversed.Evidence().First
	if got.Hash() != want.Hash() {
		t.Fatalf("pair order changed the offense: %v", err)
	}

	contexts := map[string]func(*SlashHeaderContext){
		"foreign chain parent": func(c *SlashHeaderContext) { c.ParentHash = crypto.HashStr("other-chain") },
		"missing genesis":      func(c *SlashHeaderContext) { c.Genesis = crypto.Hash32{} },
		"before activation":    func(c *SlashHeaderContext) { c.ActivationHeight = 200 },
		"inclusion too early":  func(c *SlashHeaderContext) { c.InclusionHeight = 100 },
		"outside committee":    func(c *SlashHeaderContext) { c.Committee = []crypto.ValidatorPubKey{outsider} },
	}
	for name, mutate := range contexts {
		context := valid
		mutate(&context)
		if _, err := VerifySlashHeaderProof(proof, context); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	for name, second := range map[string]BlockHeader{"same header": proof.First, "other height": sign(101, "b")} {
		if _, err := VerifySlashHeaderProof(SlashBlockProof{First: proof.First, Second: second}, valid); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

package consensus

import (
	"bytes"
	"io"
	"log/slog"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func TestFinalityParticipationReceiptRequiresCanonicalParentAndCommitteeSignatures(t *testing.T) {
	var privs []crypto.ValidatorPrivKey
	var pubs []crypto.ValidatorPubKey
	for range 3 {
		priv, pub, err := crypto.GenerateValidatorKey()
		if err != nil {
			t.Fatal(err)
		}
		privs = append(privs, priv)
		pubs = append(pubs, pub)
	}
	chain, parent := finalityTestChain(t, "participation")
	registry := core.NewValidatorRegistry()
	registry.InitFromGenesis(pubs, core.MinStakeNAPR*10)
	engine := NewEngine(Config{
		Validators: pubs, Registry: registry, BFTThreshold: 0.667,
		SecurityHardeningActivationHeight:  1,
		ValidatorPenaltyV2ActivationHeight: 2,
	}, chain, core.NewMempool(core.DefaultMempoolConfig()),
		slog.New(slog.NewTextHandler(io.Discard, nil)))

	receipt := core.FinalityParticipationReceipt{
		Height: parent.Header.Height, BlockHash: parent.Hash(),
		ThresholdPPM: 667_000,
		Committee:    append([]crypto.ValidatorPubKey(nil), pubs...),
	}
	for i := 0; i < 2; i++ {
		vote := signedFinalityVoteForTest(t, privs[i], pubs[i], receipt.Height, receipt.BlockHash)
		receipt.Votes = append(receipt.Votes, core.FinalityParticipationVote{
			Validator: vote.ValidatorPub, VoteVersion: vote.Version, Signature: vote.Signature,
		})
	}
	sortParticipationVotes(receipt.Votes)
	sortParticipationCommittee(receipt.Committee)
	tx, err := core.FinalityParticipationTx(receipt)
	if err != nil {
		t.Fatal(err)
	}
	candidate := &core.Block{Header: core.BlockHeader{
		Height: parent.Header.Height + 1, PrevHash: parent.Hash(),
	}, Txs: []core.Transaction{tx}}
	if err := engine.validateFinalityParticipationBlock(candidate); err != nil {
		t.Fatalf("valid parent-bound participation receipt rejected: %v", err)
	}

	wrongParent := *candidate
	wrongParent.Header.PrevHash = crypto.HashBytes([]byte("other parent"))
	if err := engine.validateFinalityParticipationBlock(&wrongParent); err == nil {
		t.Fatal("receipt for another parent was accepted")
	}

	badSignature := receipt
	badSignature.Votes = append([]core.FinalityParticipationVote(nil), receipt.Votes...)
	badSignature.Votes[0].Signature = bytes.Repeat([]byte{0xA5}, 64)
	badTx, err := core.FinalityParticipationTx(badSignature)
	if err != nil {
		t.Fatal(err)
	}
	badBlock := &core.Block{Header: candidate.Header, Txs: []core.Transaction{badTx}}
	if err := engine.validateFinalityParticipationBlock(badBlock); err == nil {
		t.Fatal("invalid participation signature was accepted")
	}

	engine.cfg.ValidatorPenaltyV2ActivationHeight = 0
	if err := engine.validateFinalityParticipationBlock(candidate); err == nil {
		t.Fatal("participation receipt was accepted while the fork was disabled")
	}
}

func sortParticipationVotes(votes []core.FinalityParticipationVote) {
	for i := 0; i < len(votes); i++ {
		for j := i + 1; j < len(votes); j++ {
			if bytes.Compare(votes[i].Validator, votes[j].Validator) > 0 {
				votes[i], votes[j] = votes[j], votes[i]
			}
		}
	}
}

func sortParticipationCommittee(committee []crypto.ValidatorPubKey) {
	for i := 0; i < len(committee); i++ {
		for j := i + 1; j < len(committee); j++ {
			if bytes.Compare(committee[i], committee[j]) > 0 {
				committee[i], committee[j] = committee[j], committee[i]
			}
		}
	}
}

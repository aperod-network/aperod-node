package consensus

import (
	"strings"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestFutureChainBoundVotesRemainDisabled(t *testing.T) {
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	chain, block := finalityTestChain(t, "future-chain-bound-votes-disabled")
	engine := finalityVoteEngineForTest(t, chain, []crypto.ValidatorPubKey{public}, nil)
	genesis := chain.GetByHeight(0)
	if genesis == nil {
		t.Fatal("fixture missing genesis")
	}
	message, err := crypto.ChainBoundFinalityVoteMessage(genesis.Hash(), block.Header.Height, block.Hash())
	if err != nil {
		t.Fatal(err)
	}
	signature, err := private.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.VerifyChainBoundFinalityVote(genesis.Hash(), block.Header.Height, block.Hash(), public, signature); err != nil {
		t.Fatal("cryptographic v3 control failed", err)
	}
	vote := FinalizeMsg{
		Height: block.Header.Height, BlockHash: block.Hash(),
		Version: crypto.FinalityVoteVersionChainBound, ValidatorPub: public, Signature: signature,
	}
	if err := engine.HandleVote(vote); err == nil || !strings.Contains(err.Error(), "version 3") {
		t.Fatalf("current engine did not reject a valid future-format vote at its version gate: %v", err)
	}
	if engine.IsFinalized(block.Header.Height) || len(engine.votesByHeight) != 0 || len(engine.futureVotes) != 0 {
		t.Fatal("disabled-format vote changed finality state")
	}
	if err := engine.HandleVote(signedFinalityVoteForTest(t, private, public, block.Header.Height, block.Hash())); err != nil {
		t.Fatal("existing vote format stopped working", err)
	}
	if !engine.IsFinalized(block.Header.Height) {
		t.Fatal("existing-format valid control did not finalize")
	}
}

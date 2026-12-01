package core

import (
	"errors"
	"reflect"
	"testing"

	"github.com/aperod/aperod/crypto"
)

type failingKeyImageIndex struct {
	err   error
	reads int
}

func (s *failingKeyImageIndex) IsKeyImageSpent(crypto.KeyImage) (bool, error) {
	s.reads++
	if s.reads == 1 {
		return false, s.err
	}
	return false, nil
}
func (*failingKeyImageIndex) MarkKeyImageSpent(crypto.KeyImage) error { return nil }
func (*failingKeyImageIndex) DeleteKeyImage(crypto.KeyImage) error    { return nil }

func TestHasSpentKeyImagePreservesFirstStorageError(t *testing.T) {
	sentinel := errors.New("key image index read failed")
	index := &failingKeyImageIndex{err: sentinel}
	set := NewUTXOSetWithDB(index)
	image := preflightTestKeyImage(t)
	spent, err := set.HasSpentKeyImage(image)
	if spent || !errors.Is(err, sentinel) || index.reads != 1 {
		t.Fatalf("first failed read was hidden by retry: spent=%v err=%v reads=%d", spent, err, index.reads)
	}
	if spent, err := set.HasSpentKeyImage(image); spent || err != nil || index.reads != 2 {
		t.Fatalf("independent retry after recovery failed: %v %v", spent, err)
	}
	// The in-memory known-spent result needs no disk read.
	set.mu.Lock()
	canonical, err := crypto.CanonicalKeyImage(image)
	if err != nil {
		set.mu.Unlock()
		t.Fatal(err)
	}
	set.keyImages.recent = map[crypto.KeyImage]struct{}{canonical: {}}
	set.mu.Unlock()
	if spent, err := set.HasSpentKeyImage(image); !spent || err != nil || index.reads != 2 {
		t.Fatalf("known spent image consulted unavailable storage: %v %v", spent, err)
	}
}

func TestLPoDVerifierRejectsKeyImageStorageFailureWithoutMutation(t *testing.T) {
	for _, operation := range []uint8{LPoDDeposit, LPoDTopUp} {
		action, owner, source, set := beneficiaryAdmissionFixture(t)
		action.Action = operation
		if operation == LPoDTopUp {
			action.Nonce = 1
		}
		tx := signHistoricalBeneficiaryAction(t, action, owner, source)
		verifier := NewTxVerifier(set)
		verifier.SetLPoDDailyUpgradeHeight(1)
		if err := verifier.VerifyTxAtHeight(tx, 100); err != nil {
			t.Fatalf("funded signed control failed: %v", err)
		}
		before := set.TakeSnapshot()
		sentinel := errors.New("lpod key image index unavailable")
		index := &failingKeyImageIndex{err: sentinel}
		set.mu.Lock()
		set.keyImages.kiDB = index
		set.mu.Unlock()
		if err := verifier.VerifyTxAtHeight(tx, 100); !errors.Is(err, sentinel) {
			t.Fatalf("operation %d hid index failure: %v", operation, err)
		}
		if !reflect.DeepEqual(before, set.TakeSnapshot()) || index.reads != 1 {
			t.Fatal("failed verification changed state or retried the failed lookup")
		}
		if err := verifier.VerifyTxAtHeight(tx, 100); err != nil {
			t.Fatalf("recovered index rejected same signed control: %v", err)
		}
	}
}

func TestApplyBlockStorageFailureLeavesWholeBlockUnchanged(t *testing.T) {
	set := NewUTXOSet()
	existing := preflightTestUTXO(t, set, 0x72)
	image := preflightTestKeyImage(t)
	tx := Transaction{Version: TxVersionBase, Inputs: []RingInput{{
		KeyImage: image, Ring: []crypto.RingMember{existing.OneTimePub},
		AmountCommit: existing.AmountCommit,
	}}}
	// A coinbase before the failing transaction must not be partially applied.
	block := &Block{Header: BlockHeader{Height: 123}, Txs: []Transaction{
		{Outputs: []Output{{OneTimePub: crypto.Point32{7}}}}, tx,
	}}
	before := set.TakeSnapshot()
	sentinel := errors.New("preflight key image index unavailable")
	index := &failingKeyImageIndex{err: sentinel}
	set.keyImages.kiDB = index
	callbacks := 0
	set.OnUTXOSpent = func(crypto.Hash32, uint32) { callbacks++ }
	if err := set.ApplyBlock(block); !errors.Is(err, sentinel) {
		t.Fatalf("preflight hid storage failure: %v", err)
	}
	if callbacks != 0 || index.reads != 1 || !reflect.DeepEqual(before, set.TakeSnapshot()) {
		t.Fatal("failed preflight wrote outputs, spentness, journal or callbacks")
	}
	// ApplyBlock is state application, not cryptographic authorization; the
	// independently signed end-to-end controls are in the external test file.
	if err := set.ApplyBlock(block); err != nil {
		t.Fatalf("preflight did not recover on independent retry: %v", err)
	}
}

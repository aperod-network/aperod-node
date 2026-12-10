package wallet

import (
	"testing"

	"filippo.io/edwards25519"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func runTestDKG(t *testing.T, threshold, total int) []ThresholdParticipantShare {
	t.Helper()
	viewKeys, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	participants := make([]*DKGParticipant, total)
	commits := make([]DKGCommitment, total)
	for i := 0; i < total; i++ {
		p, err := NewDKGParticipant(i+1, threshold, total)
		if err != nil {
			t.Fatal(err)
		}
		participants[i] = p
		commits[i] = p.Round1Commitment()
	}
	allShares := make([][]DKGPrivateShare, total)
	for to := 0; to < total; to++ {
		received := make([]DKGPrivateShare, total)
		for from := 0; from < total; from++ {
			sh, err := participants[from].ShareFor(to + 1)
			if err != nil {
				t.Fatal(err)
			}
			received[from] = sh
		}
		allShares[to] = received
	}
	shares := make([]ThresholdParticipantShare, total)
	for to := 0; to < total; to++ {
		finalShare, err := participants[to].Finalize(commits, allShares[to], viewKeys.View.Private, crypto.MainnetByte)
		if err != nil {
			t.Fatalf("participant %d finalize DKG: %v", to+1, err)
		}
		shares[to] = finalShare
	}
	for i := 1; i < total; i++ {
		if shares[i].GroupSpendPub != shares[0].GroupSpendPub || shares[i].Address != shares[0].Address {
			t.Fatalf("DKG group key mismatch between participant 1 and %d", i+1)
		}
	}
	return shares
}

func TestThresholdCLSAGDistributedSigningFullTxAndNegativeControls(t *testing.T) {
	// 2-of-3 Feldman DKG without any trusted dealer.
	shares := runTestDKG(t, 2, 3)

	// Fund the threshold wallet's stealth address with an amount-bound UTXO.
	amount := uint64(50_000_000)
	stealth, err := crypto.CreateStealthOutput(shares[0].GroupSpendPub, shares[0].SharedViewPub)
	if err != nil {
		t.Fatal(err)
	}
	inBlind, err := crypto.NewBlindFactor()
	if err != nil {
		t.Fatal(err)
	}
	inCommit, err := crypto.Commit(amount, inBlind)
	if err != nil {
		t.Fatal(err)
	}

	utxos := core.NewUTXOSet()
	ringKeys := make([]crypto.Point32, crypto.RingSize)
	ringCommits := make([]crypto.Commitment, crypto.RingSize)
	realIdx := 7
	for i := 0; i < crypto.RingSize; i++ {
		if i == realIdx {
			ringKeys[i] = stealth.OneTimePub
			ringCommits[i] = inCommit
			utxos.Add(&core.UTXO{
				TxHash:       crypto.HashStr("threshold-fund"),
				OutputIndex:  0,
				OneTimePub:   stealth.OneTimePub,
				TxPubKey:     stealth.TxPubKey,
				AmountCommit: inCommit,
				BlockHeight:  1,
			})
			continue
		}
		dk, _ := crypto.GenerateWalletKeys()
		db, _ := crypto.NewBlindFactor()
		dc, _ := crypto.Commit(1000, db)
		ringKeys[i] = dk.Spend.Public
		ringCommits[i] = dc
		utxos.Add(&core.UTXO{
			TxHash:       crypto.HashBytes([]byte("threshold-decoy"), []byte{byte(i)}),
			OutputIndex:  0,
			OneTimePub:   dk.Spend.Public,
			AmountCommit: dc,
			BlockHeight:  1,
		})
	}

	recipient, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	fee := uint64(500_000)
	sendAmt := amount - fee
	outStealth, err := crypto.CreateStealthOutput(recipient.Spend.Public, recipient.View.Public)
	if err != nil {
		t.Fatal(err)
	}
	outBlind, err := crypto.NewBlindFactor()
	if err != nil {
		t.Fatal(err)
	}
	outBinding, outCommit, err := crypto.CreateAmountBinding(sendAmt, outBlind, outStealth.OneTimePub)
	if err != nil {
		t.Fatal(err)
	}
	rp, err := crypto.ProveRange(sendAmt, outBlind)
	if err != nil {
		t.Fatal(err)
	}
	feeCommit, err := crypto.Commit(fee, crypto.BlindFactor{})
	if err != nil {
		t.Fatal(err)
	}
	pseudoOut, err := crypto.Commit(amount, outBlind)
	if err != nil {
		t.Fatal(err)
	}

	// Signers 1 and 3 sign (participant 2 is offline).
	signer1 := NewThresholdCLSAGSigner(shares[0])
	signer3 := NewThresholdCLSAGSigner(shares[2])
	signerSet := []int{1, 3}

	// Step 1: Compute and aggregate key image FIRST so tx.Hash() & Message are
	// fixed before Round1 starts.
	baseSession := ThresholdCLSAGSession{
		SessionID:       crypto.HashStr("session-1-3"),
		SignerIndices:   signerSet,
		RingKeys:        ringKeys,
		RingCommitments: ringCommits,
		PseudoOut:       pseudoOut,
		RealIdx:         realIdx,
		HsScalar:        stealth.HsScalar,
		InputBlind:      inBlind,
		PseudoBlind:     outBlind,
	}
	pki1, err := signer1.PartialKeyImage(baseSession)
	if err != nil {
		t.Fatalf("signer1 PartialKeyImage: %v", err)
	}
	pki3, err := signer3.PartialKeyImage(baseSession)
	if err != nil {
		t.Fatalf("signer3 PartialKeyImage: %v", err)
	}
	ki, err := AggregateThresholdKeyImage(
		baseSession, shares[0].GroupSpendPub, shares[0].ParticipantPubs,
		[]ThresholdPartialKeyImage{pki1, pki3},
	)
	if err != nil {
		t.Fatalf("AggregateThresholdKeyImage: %v", err)
	}

	tx := core.Transaction{
		Version: core.TxVersionAmountBinding,
		Inputs: []core.RingInput{{
			KeyImage:        ki,
			Ring:            ringKeys,
			AmountCommit:    inCommit,
			RingCommitments: ringCommits,
			PseudoOut:       pseudoOut,
		}},
		Outputs: []core.Output{{
			OneTimePub:    outStealth.OneTimePub,
			TxPubKey:      outStealth.TxPubKey,
			AmountCommit:  outCommit,
			AmountBinding: outBinding,
		}},
		Fee:         fee,
		FeeCommit:   feeCommit,
		RangeProofs: []*crypto.RangeProof{rp},
	}
	baseSession.Message = core.RingSignMessage(tx.Hash(), 0)

	// Step 2: FROST Round 1 (bound to full session digest including Message).
	decoys, err := GenerateThresholdDecoyResponses(realIdx)
	if err != nil {
		t.Fatal(err)
	}
	r1_1, err := signer1.Round1(baseSession)
	if err != nil {
		t.Fatalf("signer1 Round1: %v", err)
	}
	r1_3, err := signer3.Round1(baseSession)
	if err != nil {
		t.Fatalf("signer3 Round1: %v", err)
	}

	// Step 3: Round 2 — each signer independently verifies transcript & produces partial response.
	r2_1, err := signer1.Round2(baseSession, []ThresholdPartialKeyImage{pki1, pki3}, []ThresholdRound1Commitment{r1_1, r1_3}, decoys)
	if err != nil {
		t.Fatalf("signer1 Round2: %v", err)
	}
	r2_3, err := signer3.Round2(baseSession, []ThresholdPartialKeyImage{pki1, pki3}, []ThresholdRound1Commitment{r1_1, r1_3}, decoys)
	if err != nil {
		t.Fatalf("signer3 Round2: %v", err)
	}

	// Untrusted coordinator combines partials into a standard CLSAG signature.
	sig, err := CombineThresholdCLSAG(
		baseSession, shares[0].GroupSpendPub, shares[0].ParticipantPubs,
		[]ThresholdPartialKeyImage{pki1, pki3},
		[]ThresholdRound1Commitment{r1_1, r1_3},
		decoys,
		[]ThresholdRound2Share{r2_1, r2_3},
	)
	if err != nil {
		t.Fatalf("CombineThresholdCLSAG: %v", err)
	}
	tx.CLSAGSignatures = []*crypto.CLSAGSignature{sig}

	// Full consensus transaction verification must pass!
	if err := core.NewTxVerifier(utxos).VerifyTxAtHeight(&tx, 20); err != nil {
		t.Fatalf("threshold CLSAG v13 transaction rejected by TxVerifier: %v", err)
	}

	// Negative control 1: Nonce reuse / session replay must be rejected.
	if _, err := signer1.Round1(baseSession); err == nil {
		t.Fatal("signer1 allowed nonce reuse on already-used session")
	}
	if _, err := signer1.Round2(baseSession, []ThresholdPartialKeyImage{pki1, pki3}, []ThresholdRound1Commitment{r1_1, r1_3}, decoys); err == nil {
		t.Fatal("signer1 allowed Round2 replay after nonce erasure")
	}

	// Negative control 2: Arbitrary-point key-image oracle must be rejected!
	oracleSession := baseSession
	oracleSession.SessionID = crypto.HashStr("oracle-probe")
	oracleKeys := append([]crypto.Point32(nil), ringKeys...)
	oracleKeys[realIdx] = recipient.Spend.Public // NOT owned by GroupSpendPub + Hs*G!
	oracleSession.RingKeys = oracleKeys
	if _, err := signer1.PartialKeyImage(oracleSession); err == nil {
		t.Fatal("PartialKeyImage acted as an arbitrary-point key-image oracle")
	}
	if _, err := signer1.Round1(oracleSession); err == nil {
		t.Fatal("Round1 accepted unowned RingKeys[RealIdx]")
	}

	// Negative control 3: Coordinator mutating session between Round1 and Round2
	// under the same SessionID must be rejected by Round2.
	mutSession := baseSession
	mutSession.SessionID = crypto.HashStr("mutated-round2")
	r1Mut, err := signer1.Round1(mutSession)
	if err != nil {
		t.Fatalf("mutSession Round1: %v", err)
	}
	mutSessionAfter := mutSession
	mutSessionAfter.Message = crypto.HashStr("coordinator-swapped-message")
	if _, err := signer1.Round2(mutSessionAfter, []ThresholdPartialKeyImage{pki1, pki3}, []ThresholdRound1Commitment{r1Mut, r1_3}, decoys); err == nil {
		t.Fatal("Round2 accepted mutated session parameters after Round1")
	}

	// Negative control 4: Duplicate SignerIndices in CombineThresholdCLSAG must fail.
	dupSession := baseSession
	dupSession.SignerIndices = []int{1, 1}
	if _, err := CombineThresholdCLSAG(
		dupSession, shares[0].GroupSpendPub, shares[0].ParticipantPubs,
		[]ThresholdPartialKeyImage{pki1, pki3},
		[]ThresholdRound1Commitment{r1_1, r1_3},
		decoys,
		[]ThresholdRound2Share{r2_1, r2_3},
	); err == nil {
		t.Fatal("CombineThresholdCLSAG accepted duplicate SignerIndices")
	}

	// Negative control 5: Rogue-nonce cancellation (aggL == identity) must fail.
	// Using a 2-signer set where signer 3 submits DL = -DL_1, EL = -EL_1 and the
	// same binding factor would cancel, we directly test identity rejection by
	// choosing a crafted commitment pair where L_1 + L_3 == identity.
	negPt := func(p crypto.Point32) crypto.Point32 {
		pt, _ := crypto.PointFromBytes(p[:])
		neg := (&edwards25519.Point{}).Negate(pt)
		var out crypto.Point32
		copy(out[:], neg.Bytes())
		return out
	}
	// If signer 3 submits DL_3 = -(L_1 + rho_3 * EL_3) so that aggL == identity,
	// we can verify the identity guard directly by constructing a pair where
	// DL_1 == -DL_3 and EL_1 == EL_3 with identity-canceling points.
	// Even simpler: verify that an identity point in any individual Round-1
	// commitment (DL, DR, EL, or ER) is rejected, and that a pair whose weighted
	// sum equals identity is rejected by computeThresholdCLSAGChallenge.
	var idBytes crypto.Point32
	copy(idBytes[:], edwards25519.NewIdentityPoint().Bytes())
	badIDRound1 := r1_3
	badIDRound1.DL = idBytes
	if _, _, _, _, _, _, _, err := computeThresholdCLSAGChallenge(
		baseSession, shares[0].GroupSpendPub, shares[0].ParticipantPubs,
		[]ThresholdPartialKeyImage{pki1, pki3},
		[]ThresholdRound1Commitment{r1_1, badIDRound1},
		decoys,
	); err == nil {
		t.Fatal("identity Round-1 commitment point was accepted")
	}
	// Also verify rogue-nonce cancellation where DL_3 = -DL_1, DR_3 = -DR_1,
	// EL_3 = -EL_1, ER_3 = -ER_1 fails (either via identity check or sig verify).
	rogueR1 := ThresholdRound1Commitment{
		Index: r1_3.Index,
		DL:    negPt(r1_1.DL),
		DR:    negPt(r1_1.DR),
		EL:    negPt(r1_1.EL),
		ER:    negPt(r1_1.ER),
	}
	if _, err := CombineThresholdCLSAG(
		baseSession, shares[0].GroupSpendPub, shares[0].ParticipantPubs,
		[]ThresholdPartialKeyImage{pki1, pki3},
		[]ThresholdRound1Commitment{r1_1, rogueR1},
		decoys,
		[]ThresholdRound2Share{r2_1, r2_3},
	); err == nil {
		t.Fatal("rogue-nonce commitment substitution was accepted")
	}

	// Negative control 6: Corrupted partial key image DLEQ proof must be rejected.
	badPKI := pki3
	badPKI.PartialKI[0] ^= 0xff
	if _, err := CombineThresholdCLSAG(
		baseSession, shares[0].GroupSpendPub, shares[0].ParticipantPubs,
		[]ThresholdPartialKeyImage{pki1, badPKI},
		[]ThresholdRound1Commitment{r1_1, r1_3},
		decoys,
		[]ThresholdRound2Share{r2_1, r2_3},
	); err == nil {
		t.Fatal("corrupted partial key image passed DLEQ verification")
	}
}

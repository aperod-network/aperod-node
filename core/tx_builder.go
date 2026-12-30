// Package core — RingCT transaction builder.
// Assembles a fully-signed privacy transaction from the sender's owned UTXOs.
//
// Phase 1 limitation: decoy ring members are randomly generated.
// In production (Phase 2+) decoys are real UTXOs sampled from the chain.
package core

import (
	cryptorand "crypto/rand"
	"fmt"
	"io"
	"math"
	"math/big"
	"sort"

	"github.com/aperod/aperod/crypto"
)

// TxBuilder constructs RingCT transactions.
type TxBuilder struct {
	spendPriv             crypto.Scalar32
	viewPriv              crypto.Scalar32
	spendPub              crypto.Point32
	ownedUTXOs            []OwnedUTXO
	feePerByte            uint64      // base-fee + optional tip per byte in nAPRO
	utxoSet               *UTXOSet    // optional; if set, real chain UTXOs are used as ring decoys (Phase 2)
	decoys                []DecoyUTXO // optional caller-supplied public chain decoys
	decoyEntropy          io.Reader   // nil uses crypto/rand.Reader; per-builder test injection
	txVersion             TxVersion
	avmPayload            *AVMPayload // optional signed AVM payload; forces TxVersionAVM
	paymentRecipientProof bool
}

// NewTxBuilder creates a transaction builder for a wallet.
// ownedUTXOs must come from WalletScanner.ScanChain — amounts must be decrypted.
//
// feePerByte is the total fee per byte the sender is willing to pay (nAPRO/byte).
// It should be at least the current network BaseFee (from the latest block header)
// plus any priority tip the sender wants to add.  If zero, InitialBaseFeePerByte is used.
// Fee = EstimatedTxSize × feePerByte; 100% of BaseFee portion is burned, tip goes to validator.
func NewTxBuilder(
	spendPriv, viewPriv crypto.Scalar32,
	spendPub crypto.Point32,
	ownedUTXOs []OwnedUTXO,
	feePerByte uint64,
) *TxBuilder {
	if feePerByte == 0 {
		feePerByte = InitialBaseFeePerByte
	}
	return &TxBuilder{
		spendPriv:  spendPriv,
		viewPriv:   viewPriv,
		spendPub:   spendPub,
		ownedUTXOs: ownedUTXOs,
		feePerByte: feePerByte,
		txVersion:  TxVersionCommitmentBinding,
	}
}

// WithDecoySet wires a live UTXOSet so that ring decoy slots are filled with
// real on-chain UTXOs (Phase 2).  Without this, decoys are randomly generated
// keys (Phase 1).  Returns the builder for chaining.
func (b *TxBuilder) WithDecoySet(utxos *UTXOSet) *TxBuilder {
	b.utxoSet = utxos
	return b
}

// WithDecoys supplies public, chain-selected decoys directly. This is intended
// for offline signers: a remote node may provide decoy public keys, while all
// key derivation and signing remain local. Supplied decoys take precedence over
// a UTXOSet and are never treated as wallet-owned data.
func (b *TxBuilder) WithDecoys(decoys []DecoyUTXO) *TxBuilder {
	b.decoys = append([]DecoyUTXO(nil), decoys...)
	return b
}

// WithPaymentRecipientProof asks Build to retain the payment output's
// ephemeral scalar privately in BuildResult so the caller can independently
// verify the serialized output against the recipient address. The caller must
// call BuildResult.VerifyPaymentRecipient promptly; it zeroes the scalar.
func (b *TxBuilder) WithPaymentRecipientProof() *TxBuilder {
	b.paymentRecipientProof = true
	return b
}

// WithVersion selects the consensus transaction format used by Build and
// BuildMulti. Production callers should derive it from the next block height.
func (b *TxBuilder) WithVersion(version TxVersion) *TxBuilder {
	b.txVersion = version
	return b
}

// WithAVM attaches an already-signed AVM payload before the transaction hash
// and CLSAG signatures are computed. The payload is deep-copied so callers
// cannot mutate consensus fields while Build is running.
func (b *TxBuilder) WithAVM(payload AVMPayload) *TxBuilder {
	cloned := payload
	cloned.Code = append([]byte(nil), payload.Code...)
	cloned.Calldata = append([]byte(nil), payload.Calldata...)
	cloned.AccessList = make([]AVMAccess, len(payload.AccessList))
	for i, access := range payload.AccessList {
		cloned.AccessList[i] = AVMAccess{
			Key:   append([]byte(nil), access.Key...),
			Write: access.Write,
		}
	}
	b.avmPayload = &cloned
	if b.txVersion == TxVersionAmountBinding || b.txVersion == TxVersionAVMAmountBinding {
		b.txVersion = TxVersionAVMAmountBinding
	} else {
		b.txVersion = TxVersionAVM
	}
	return b
}

// BuildResult contains the signed transaction and its metadata.
type BuildResult struct {
	Tx           Transaction
	ChangeAmount uint64
	TotalFee     uint64
	InputCount   int
	OutputCount  int
	// ChangeBlind is the Pedersen blinding factor of the change output.
	// Callers must store this in utxo_blinds to be able to spend the change later.
	// Zero if there is no change output.
	ChangeBlind crypto.BlindFactor
	// ChangeOutIdx is the index of the change output within Tx.Outputs.
	// -1 if there is no change output.
	ChangeOutIdx int
	// PayBlind is the Pedersen blinding factor of the payment output.
	// Must be stored in utxo_blinds for the recipient so they can spend received funds.
	PayBlind crypto.BlindFactor
	// PayOutIdx is the index of the payment output within Tx.Outputs (always 0).
	PayOutIdx int
	// RealDecoyCount is the total number of ring slots filled with real
	// on-chain UTXOs (Phase 2 decoys) across all inputs.
	RealDecoyCount int
	// FallbackDecoyCount is the total number of ring slots that could not be
	// filled with real decoys and fell back to randomly-generated Phase 1 keys.
	// A non-zero value means privacy is degraded: the ring contains provably
	// fake members that can be distinguished from real UTXOs.
	FallbackDecoyCount int
	// SelectedUTXOs are the owned UTXOs that were consumed as real inputs,
	// ordered identically to Tx.Inputs.  Callers use this to map a
	// per-input verification failure (e.g. "double-spend at input i") back
	// to the exact source UTXO (TxHash, OutputIndex) so wallets can skip
	// only the failing candidate instead of discarding all of them.
	SelectedUTXOs []OwnedUTXO

	// These fields are intentionally private and omitted from JSON. They are
	// only populated when WithPaymentRecipientProof is requested, and are
	// zeroed by VerifyPaymentRecipient.
	paymentEphemeralSecret crypto.Scalar32
	hasPaymentProof        bool
}

// VerifyPaymentRecipient proves that the actual built payment output is the
// one-time key derived from recipient's public keys and the ephemeral scalar
// used to construct it. The scalar is wiped whether verification succeeds or
// fails.
func (r *BuildResult) VerifyPaymentRecipient(recipient crypto.Address) error {
	if r == nil {
		return fmt.Errorf("nil build result")
	}
	defer func() {
		r.DiscardPaymentRecipientProof()
	}()
	if !r.hasPaymentProof {
		return fmt.Errorf("payment recipient proof is unavailable or already consumed")
	}
	if r.PayOutIdx < 0 || r.PayOutIdx >= len(r.Tx.Outputs) {
		return fmt.Errorf("payment output index %d is outside transaction outputs", r.PayOutIdx)
	}
	_, spendPub, viewPub, err := crypto.DecodeAddress(recipient)
	if err != nil {
		return fmt.Errorf("decode recipient address: %w", err)
	}
	expected, err := crypto.CreateStealthOutputFromEphemeralBytes(spendPub, viewPub, [32]byte(r.paymentEphemeralSecret))
	if err != nil {
		return fmt.Errorf("derive expected recipient output: %w", err)
	}
	actual := r.Tx.Outputs[r.PayOutIdx]
	if actual.TxPubKey != expected.TxPubKey {
		return fmt.Errorf("payment output transaction public key does not match recipient derivation")
	}
	if actual.OneTimePub != expected.OneTimePub {
		return fmt.Errorf("payment output one-time key does not belong to recipient address")
	}
	return nil
}

// DiscardPaymentRecipientProof zeroes any transient ephemeral scalar retained
// for recipient verification. Call this if a BuildResult will not be verified.
func (r *BuildResult) DiscardPaymentRecipientProof() {
	if r == nil {
		return
	}
	crypto.ZeroBytes(r.paymentEphemeralSecret[:])
	r.hasPaymentProof = false
}

// Build constructs a signed RingCT transaction.
//
// amount — payment in base units (1 APRO = 100_000_000).
// recipient — Aperod address of the payment recipient.
// changeAddr — sender's own address for the change output.
func (b *TxBuilder) Build(amount uint64, recipient, changeAddr crypto.Address) (*BuildResult, error) {
	if amount == 0 {
		return nil, fmt.Errorf("amount must be > 0")
	}
	if err := crypto.Validate(recipient); err != nil {
		return nil, fmt.Errorf("invalid recipient address: %w", err)
	}
	if err := crypto.Validate(changeAddr); err != nil {
		return nil, fmt.Errorf("invalid change address: %w", err)
	}
	if txVersionIsAVM(b.txVersion) {
		if b.avmPayload == nil {
			return nil, fmt.Errorf("AVM transaction requires WithAVM")
		}
		if err := b.avmPayload.Validate(); err != nil {
			return nil, fmt.Errorf("invalid AVM payload: %w", err)
		}
	} else if b.avmPayload != nil {
		return nil, fmt.Errorf("AVM payload requires transaction version %d", TxVersionAVM)
	}
	isBurn := crypto.IsBurnAddress(recipient)
	if isBurn &&
		b.txVersion != TxVersionCommitmentBinding &&
		!txVersionUsesCLSAG(b.txVersion) {
		return nil, fmt.Errorf("intentional burn is unavailable before RingCT v4 activation")
	}

	// Sort available UTXOs largest-first for greedy selection.
	available := make([]OwnedUTXO, len(b.ownedUTXOs))
	copy(available, b.ownedUTXOs)
	sort.Slice(available, func(i, j int) bool {
		return available[i].Amount > available[j].Amount
	})

	// Deduplicate by OneTimePub: outputs that share a one-time public key
	// share the same key image (e.g. height-0 admin mints to one address —
	// OneTimePub = spendPub + 0*G for all of them).  A transaction spending
	// two such outputs would carry duplicate key images and be rejected by
	// consensus, so only one of them can ever be spent.  Keep the largest
	// (list is sorted largest-first, so the first occurrence wins).
	{
		seen := make(map[crypto.Point32]struct{}, len(available))
		uniq := available[:0]
		for _, u := range available {
			if _, dup := seen[u.OneTimePub]; dup {
				continue
			}
			seen[u.OneTimePub] = struct{}{}
			uniq = append(uniq, u)
		}
		available = uniq
	}

	// ── UTXO selection: iterate until fee estimate stabilizes ────────────────
	// Fee = estimated_tx_size_bytes × feePerByte.
	// We iterate: pick UTXOs → estimate size → recalculate fee → check again.
	// In practice this converges in ≤2 iterations because adding one UTXO
	// changes fee by at most one input's weight (~576 bytes × feePerByte).
	const maxInputs = defaultMaxTxInputs
	var (
		selected     []OwnedUTXO
		totalIn      uint64
		estimatedFee uint64
	)
	// Rough initial fee: assume 1 input, 2 outputs (pay + change).
	// txBytesPerInput already includes the MLSAG signature bytes.
	// txBytesPerOutput already includes the range proof bytes.
	initialOutputs := 2
	burnExtraBytes := 0
	if isBurn {
		initialOutputs = 1
		burnExtraBytes = len(IntentionalBurnExtra(amount))
	}
	avmPayloadBytes := 0
	var avmGasFee uint64
	if b.avmPayload != nil {
		avmPayloadBytes = len(b.avmPayload.canonicalBytes(true))
		var err error
		avmGasFee, err = AVMGasFee(b.avmPayload.GasLimit)
		if err != nil {
			return nil, err
		}
	}
	initialSize := txEstimatedSize(b.txVersion, 1, initialOutputs) + burnExtraBytes + avmPayloadBytes
	if initialSize < 0 {
		return nil, fmt.Errorf("transaction fee size is invalid")
	}
	initialBytes := uint64(initialSize)
	if initialBytes > (^uint64(0)-avmGasFee)/b.feePerByte {
		return nil, fmt.Errorf("transaction fee estimate overflows uint64")
	}
	estimatedFee = initialBytes*b.feePerByte + avmGasFee
	if amount > ^uint64(0)-estimatedFee {
		return nil, fmt.Errorf("amount plus fee overflows uint64")
	}
	needed := amount + estimatedFee

	for _, u := range available {
		if totalIn >= needed {
			break
		}
		selected = append(selected, u)
		totalIn += u.Amount
		if len(selected) >= maxInputs {
			break
		}
	}
	// Recalculate fee based on actual number of selected inputs.
	nOut := 2 // pay + change; refined below
	if isBurn {
		nOut = 1 // possible change output
	}
	actualSize := txEstimatedSize(b.txVersion, len(selected), nOut) + burnExtraBytes + avmPayloadBytes
	if actualSize < 0 {
		return nil, fmt.Errorf("transaction fee size is invalid")
	}
	actualBytes := uint64(actualSize)
	if actualBytes > (^uint64(0)-avmGasFee)/b.feePerByte {
		return nil, fmt.Errorf("transaction fee estimate overflows uint64")
	}
	estimatedFee = actualBytes*b.feePerByte + avmGasFee
	if amount > ^uint64(0)-estimatedFee {
		return nil, fmt.Errorf("amount plus fee overflows uint64")
	}
	needed = amount + estimatedFee

	if totalIn < needed {
		return nil, fmt.Errorf("insufficient funds: have %d, need %d (amount %d + fee %d)",
			totalIn, needed, amount, estimatedFee)
	}

	changeAmount := totalIn - amount - estimatedFee
	hasChange := changeAmount > 0
	totalFee := estimatedFee
	if isBurn {
		if totalFee > ^uint64(0)-amount {
			return nil, fmt.Errorf("intentional burn fee overflows uint64")
		}
		totalFee += amount
	}

	// ── Fee commitment ────────────────────────────────────────────────────────
	// Fee is a public plaintext value, so its Pedersen commitment uses a zero
	// blinding factor.  This lets VerifyTx enforce C_fee == Commit(fee, 0),
	// closing the negative-fee inflation path where an attacker could set C_fee
	// to a commitment to a negative number while keeping ΣC_in = ΣC_out + C_fee
	// balanced.  The blind-balance constraint still holds with r_fee = 0:
	//   Σr_in = Σr_out + 0  →  Σr_in = Σr_out.
	var feeBlind crypto.BlindFactor // zero blind — fee is public, not hidden
	feeCommit, err := crypto.Commit(totalFee, feeBlind)
	if err != nil {
		return nil, fmt.Errorf("fee commit: %w", err)
	}

	// ── Pedersen blind balancing ──────────────────────────────────────────────
	// Commitment balance constraint: ΣC_in = ΣC_out + C_fee
	// Blind constraint:              Σr_in = Σr_out + r_fee
	//
	// Strategy (Monero-style):
	//   • If hasChange: pay blind is random, change blind balances.
	//     change_blind = Σr_in - r_pay - r_fee
	//   • If !hasChange: pay blind balances directly.
	//     pay_blind = Σr_in - r_fee
	inBlinds := make([]crypto.BlindFactor, len(selected))
	for i, u := range selected {
		if err := validateOwnedUTXOOpening(u); err != nil {
			return nil, fmt.Errorf("input opening [%d]: %w", i, err)
		}
		inBlinds[i] = u.Blind
	}

	// ── Build outputs ─────────────────────────────────────────────────────────
	type outEntry struct {
		output          Output
		blind           crypto.BlindFactor
		amount          uint64
		ephemeralSecret crypto.Scalar32
	}

	var outEntries []outEntry
	defer func() {
		for i := range outEntries {
			crypto.ZeroBytes(outEntries[i].ephemeralSecret[:])
		}
	}()
	var changeBlindResult crypto.BlindFactor
	var payBlindResult crypto.BlindFactor
	changeOutIdx := -1

	if isBurn && hasChange {
		changeBlind, err := crypto.BlindSum(inBlinds, []crypto.BlindFactor{feeBlind})
		if err != nil {
			return nil, fmt.Errorf("change blind sum: %w", err)
		}
		chOut, err := txBuildOutputWithBlind(changeAddr, changeAmount, changeBlind)
		if err != nil {
			return nil, fmt.Errorf("build change output: %w", err)
		}
		outEntries = append(outEntries, outEntry{output: chOut, blind: changeBlind, amount: changeAmount})
		changeBlindResult = changeBlind
		changeOutIdx = 0
	} else if hasChange {
		// Payment blind: random (recipient cannot see our change balance)
		payOut, payBlind, ephemeral, err := txBuildOutputWithEphemeral(recipient, amount, nil)
		if err != nil {
			return nil, fmt.Errorf("build payment output: %w", err)
		}
		outEntries = append(outEntries, outEntry{output: payOut, blind: payBlind, amount: amount, ephemeralSecret: ephemeral})
		payBlindResult = payBlind

		// Change blind: computed so that ΣC_in == C_pay + C_change + C_fee
		changeBlind, err := crypto.BlindSum(inBlinds, []crypto.BlindFactor{payBlind, feeBlind})
		if err != nil {
			return nil, fmt.Errorf("change blind sum: %w", err)
		}
		chOut, err := txBuildOutputWithBlind(changeAddr, changeAmount, changeBlind)
		if err != nil {
			return nil, fmt.Errorf("build change output: %w", err)
		}
		outEntries = append(outEntries, outEntry{output: chOut, blind: changeBlind, amount: changeAmount})
		changeBlindResult = changeBlind
		changeOutIdx = 1
	} else if !isBurn {
		// No change: payment blind balances the equation directly
		// pay_blind = Σr_in - r_fee
		payBlind, err := crypto.BlindSum(inBlinds, []crypto.BlindFactor{feeBlind})
		if err != nil {
			return nil, fmt.Errorf("pay blind sum: %w", err)
		}
		payOut, _, ephemeral, err := txBuildOutputWithEphemeral(recipient, amount, &payBlind)
		if err != nil {
			return nil, fmt.Errorf("build payment output: %w", err)
		}
		outEntries = append(outEntries, outEntry{output: payOut, blind: payBlind, amount: amount, ephemeralSecret: ephemeral})
		payBlindResult = payBlind
	}

	// ── Sample decoys for Phase 2 ring construction ───────────────────────────
	// Each ring needs RingSize-1 decoys.  Exclude the real inputs' pub keys
	// so the wallet's own outputs are not also used as decoys in the same tx.
	var allDecoys []DecoyUTXO
	if len(b.decoys) > 0 {
		// A remote material service cannot know which inputs local coin
		// selection will consume. Exclude them here so an owned real output
		// never appears twice in its own ring.
		exclude := make(map[crypto.Point32]struct{}, len(selected))
		for _, u := range selected {
			exclude[u.OneTimePub] = struct{}{}
		}
		for _, d := range b.decoys {
			if _, isInput := exclude[d.OneTimePub]; !isInput {
				allDecoys = append(allDecoys, d)
			}
		}
	} else if b.utxoSet != nil {
		excludePubs := make(map[crypto.Point32]bool, len(selected))
		for _, u := range selected {
			excludePubs[u.OneTimePub] = true
		}
		need := len(selected) * (crypto.RingSize - 1)
		var err error
		allDecoys, err = b.sampleChainDecoys(need, excludePubs, txVersionUsesCLSAG(b.txVersion))
		if err != nil {
			return nil, fmt.Errorf("sample chain decoys: %w", err)
		}
	}

	// ── Build ring inputs and derive one-time spend keys ─────────────────────
	inputs := make([]RingInput, len(selected))
	inputPrivKeys := make([]crypto.Scalar32, len(selected))
	inputRealIdxs := make([]int, len(selected))
	var totalFallbackDecoys int
	var totalRealDecoys int

	for i, u := range selected {
		// one_time_priv = Hs + spend_priv
		oneTimePriv, err := crypto.AddScalars(u.HsScalar, b.spendPriv)
		if err != nil {
			return nil, fmt.Errorf("derive one-time priv key [%d]: %w", i, err)
		}
		inputPrivKeys[i] = oneTimePriv

		// Assign a non-overlapping slice of decoys to this ring.
		start := i * (crypto.RingSize - 1)
		end := start + (crypto.RingSize - 1)
		if end > len(allDecoys) {
			end = len(allDecoys)
		}
		var ringDecoys []DecoyUTXO
		if start < end {
			ringDecoys = allDecoys[start:end]
		}

		if txVersionUsesCLSAG(b.txVersion) && len(ringDecoys) != crypto.RingSize-1 {
			return nil, fmt.Errorf("CLSAG transaction requires %d real on-chain decoys per input", crypto.RingSize-1)
		}
		ring, realIdx, fallbacks, err := txBuildRing(u.OneTimePub, ringDecoys)
		if err != nil {
			return nil, fmt.Errorf("build ring [%d]: %w", i, err)
		}
		inputRealIdxs[i] = realIdx
		totalFallbackDecoys += fallbacks
		totalRealDecoys += (crypto.RingSize - 1) - fallbacks

		ki, err := crypto.ComputeKeyImage(oneTimePriv, u.OneTimePub)
		if err != nil {
			return nil, fmt.Errorf("compute key image [%d]: %w", i, err)
		}

		inputs[i] = RingInput{
			KeyImage:     ki,
			Ring:         ring,
			AmountCommit: u.AmountCommit,
			RealIndex:    uint8(realIdx), // #nosec G115 -- Canonical ring selection returns an index in [0, crypto.RingSize), currently 16.
		}
		if txVersionUsesCLSAG(b.txVersion) {
			commits := make([]crypto.Commitment, crypto.RingSize)
			di := 0
			for j := range commits {
				if j == realIdx {
					commits[j] = u.AmountCommit
				} else {
					commits[j] = ringDecoys[di].AmountCommit
					di++
				}
			}
			inputs[i].RingCommitments = commits
			inputs[i].RealIndex = 0 // never serialize or hash a real position in v5
		}
	}

	// ── Range proofs ──────────────────────────────────────────────────────────
	outputs := make([]Output, len(outEntries))
	rangeProofs := make([]*crypto.RangeProof, len(outEntries))
	for i, e := range outEntries {
		outputs[i] = e.output
		if txVersionUsesAmountBinding(b.txVersion) {
			// The old EncAmount is readable by a static view key and is not
			// authenticated by RingCT. Keep it zero for the new format.
			outputs[i].EncAmount = [8]byte{}
			binding, aggregateCommit, bindingErr := crypto.CreateAmountBinding(
				e.amount, e.blind, e.output.OneTimePub,
			)
			if bindingErr != nil {
				return nil, fmt.Errorf("amount binding [%d]: %w", i, bindingErr)
			}
			if aggregateCommit != e.output.AmountCommit {
				return nil, fmt.Errorf("amount binding [%d]: aggregate commitment mismatch", i)
			}
			outputs[i].AmountBinding = binding
		}
		proof, err := crypto.ProveRange(e.amount, e.blind)
		if err != nil {
			return nil, fmt.Errorf("range proof [%d]: %w", i, err)
		}
		rangeProofs[i] = proof
	}

	// ── Assemble unsigned transaction ─────────────────────────────────────────
	var pseudoBlinds []crypto.BlindFactor
	tx := Transaction{
		Version:     b.txVersion,
		Inputs:      inputs,
		Outputs:     outputs,
		Fee:         totalFee,
		FeeCommit:   feeCommit,
		RangeProofs: rangeProofs,
		AVM:         b.avmPayload,
	}
	if tx.UsesCLSAG() {
		pseudoBlinds = make([]crypto.BlindFactor, len(inputs))
		for i := 0; i < len(inputs)-1; i++ {
			pseudoBlinds[i], err = crypto.NewBlindFactor()
			if err != nil {
				return nil, fmt.Errorf("pseudo blind [%d]: %w", i, err)
			}
		}
		outBlinds := []crypto.BlindFactor{feeBlind}
		for _, e := range outEntries {
			outBlinds = append(outBlinds, e.blind)
		}
		pseudoBlinds[len(inputs)-1], err = crypto.BlindSum(outBlinds, pseudoBlinds[:len(inputs)-1])
		if err != nil {
			return nil, fmt.Errorf("final pseudo blind: %w", err)
		}
		for i := range inputs {
			tx.Inputs[i].PseudoOut, err = crypto.Commit(selected[i].Amount, pseudoBlinds[i])
			if err != nil {
				return nil, fmt.Errorf("pseudo output [%d]: %w", i, err)
			}
		}
		tx.CLSAGSignatures = make([]*crypto.CLSAGSignature, len(inputs))
	} else {
		tx.Signatures = make([]*crypto.MLSAGSignature, len(inputs))
	}
	if isBurn {
		tx.Extra = IntentionalBurnExtra(amount)
	}

	// ── MLSAG sign each input ─────────────────────────────────────────────────
	txHash := tx.Hash()
	for i := range inputs {
		msg := ringSignMessage(txHash, uint32(i))
		var sig *crypto.MLSAGSignature
		var err error
		if tx.UsesCLSAG() {
			cs, signErr := crypto.CLSAGSign(msg, inputs[i].Ring, inputs[i].RingCommitments, tx.Inputs[i].PseudoOut, inputRealIdxs[i], inputPrivKeys[i], selected[i].Blind, pseudoBlinds[i])
			if signErr != nil {
				return nil, fmt.Errorf("clsag sign [%d]: %w", i, signErr)
			}
			tx.CLSAGSignatures[i] = cs
			tx.Inputs[i].KeyImage = cs.KeyImage
			continue
		}
		if tx.Version == TxVersionCommitmentBinding {
			sig, err = crypto.MLSAGSignV4(
				msg,
				inputs[i].Ring,
				inputRealIdxs[i],
				inputPrivKeys[i],
				selected[i].Blind,
				selected[i].Amount,
			)
		} else {
			sig, err = crypto.MLSAGSign(
				msg,
				inputs[i].Ring,
				inputRealIdxs[i],
				inputPrivKeys[i],
			)
		}
		if err != nil {
			return nil, fmt.Errorf("mlsag sign [%d]: %w", i, err)
		}
		tx.Signatures[i] = sig
		tx.Inputs[i].KeyImage = sig.KeyImage
	}

	result := &BuildResult{
		Tx:           tx,
		ChangeAmount: changeAmount,
		TotalFee:     totalFee,
		InputCount:   len(inputs),
		OutputCount:  len(outputs),
		ChangeBlind:  changeBlindResult,
		ChangeOutIdx: changeOutIdx,
		PayBlind:     payBlindResult,
		PayOutIdx: func() int {
			if isBurn {
				return -1
			}
			return 0
		}(),
		RealDecoyCount:     totalRealDecoys,
		FallbackDecoyCount: totalFallbackDecoys,
		SelectedUTXOs:      selected,
	}
	if b.paymentRecipientProof && !isBurn && result.PayOutIdx < len(outEntries) {
		result.paymentEphemeralSecret = outEntries[result.PayOutIdx].ephemeralSecret
		result.hasPaymentProof = true
	}
	return result, nil
}

func validateOwnedUTXOOpening(utxo OwnedUTXO) error {
	commitment, err := crypto.Commit(utxo.Amount, utxo.Blind)
	if err != nil {
		return fmt.Errorf("invalid amount or blind: %w", err)
	}
	if commitment != utxo.AmountCommit {
		return fmt.Errorf("amount/blind do not open the selected UTXO commitment")
	}
	return nil
}

// txBuildOutputWithBlind creates an Output using a specified blind factor.
// Used for the change output and the "no change" payment path where the blind
// is computed to satisfy the Pedersen commitment balance constraint.
func txBuildOutputWithBlind(addr crypto.Address, amount uint64, blind crypto.BlindFactor) (Output, error) {
	_, spendPub, viewPub, err := crypto.DecodeAddress(addr)
	if err != nil {
		return Output{}, fmt.Errorf("decode address: %w", err)
	}

	so, err := crypto.CreateStealthOutput(spendPub, viewPub)
	if err != nil {
		return Output{}, fmt.Errorf("stealth output: %w", err)
	}

	commit, err := crypto.Commit(amount, blind)
	if err != nil {
		return Output{}, err
	}

	encAmount := EncryptAmount(amount, &so.HsScalar)

	return Output{
		OneTimePub:   so.OneTimePub,
		TxPubKey:     so.TxPubKey,
		AmountCommit: commit,
		EncAmount:    encAmount,
	}, nil
}

// txBuildOutputWithEphemeral creates a payment output and returns the
// ephemeral scalar required to verify the output's recipient derivation. The
// caller owns the scalar and must either move it into a private proof result
// or zero it.
func txBuildOutputWithEphemeral(addr crypto.Address, amount uint64, blind *crypto.BlindFactor) (Output, crypto.BlindFactor, crypto.Scalar32, error) {
	_, spendPub, viewPub, err := crypto.DecodeAddress(addr)
	if err != nil {
		return Output{}, crypto.BlindFactor{}, crypto.Scalar32{}, fmt.Errorf("decode address: %w", err)
	}
	so, ephemeral, err := crypto.CreateStealthOutputWithEphemeralSecret(spendPub, viewPub)
	if err != nil {
		return Output{}, crypto.BlindFactor{}, crypto.Scalar32{}, fmt.Errorf("stealth output: %w", err)
	}
	var payBlind crypto.BlindFactor
	if blind == nil {
		payBlind, err = crypto.DeterministicPaymentBlind(so.HsScalar, amount)
		if err != nil {
			crypto.ZeroBytes(ephemeral[:])
			return Output{}, crypto.BlindFactor{}, crypto.Scalar32{}, err
		}
	} else {
		payBlind = *blind
	}
	commit, err := crypto.Commit(amount, payBlind)
	if err != nil {
		crypto.ZeroBytes(ephemeral[:])
		return Output{}, crypto.BlindFactor{}, crypto.Scalar32{}, err
	}
	encAmount := EncryptAmount(amount, &so.HsScalar)
	return Output{
		OneTimePub:   so.OneTimePub,
		TxPubKey:     so.TxPubKey,
		AmountCommit: commit,
		EncAmount:    encAmount,
	}, payBlind, ephemeral, nil
}

// ─── Private helpers ──────────────────────────────────────────────────────────

// txBuildOutput creates an Output for addr carrying amount in base units.
func txBuildOutput(addr crypto.Address, amount uint64) (Output, crypto.BlindFactor, error) {
	_, spendPub, viewPub, err := crypto.DecodeAddress(addr)
	if err != nil {
		return Output{}, crypto.BlindFactor{}, fmt.Errorf("decode address: %w", err)
	}

	so, err := crypto.CreateStealthOutput(spendPub, viewPub)
	if err != nil {
		return Output{}, crypto.BlindFactor{}, fmt.Errorf("stealth output: %w", err)
	}

	// Deterministic blind derived from shared ECDH secret so the recipient
	// can always recover it with their view key (no external storage needed).
	blind, err := crypto.DeterministicPaymentBlind(so.HsScalar, amount)
	if err != nil {
		return Output{}, crypto.BlindFactor{}, err
	}
	commit, err := crypto.Commit(amount, blind)
	if err != nil {
		return Output{}, crypto.BlindFactor{}, err
	}

	encAmount := EncryptAmount(amount, &so.HsScalar)

	return Output{
		OneTimePub:   so.OneTimePub,
		TxPubKey:     so.TxPubKey,
		AmountCommit: commit,
		EncAmount:    encAmount,
	}, blind, nil
}

// txBuildRing assembles a ring of RingSize with the real key at an independently
// randomized position. The real position is private signing state, not a
// function of the public key.
//
// Phase 2 (decoys provided): decoy slots use real on-chain UTXOs from the supplied
// slice.  Each DecoyUTXO contributes its OneTimePub to the ring; the caller must
// supply at least RingSize-1 entries.  If fewer are provided, remaining slots are
// filled with randomly-generated keys (Phase 1 fallback for that slot).
//
// Phase 1 (decoys nil or empty): all decoy slots use randomly-generated keys.
//
// Returns (ring, realIdx, fallbackCount, error) where fallbackCount is the number
// of slots that could not be filled with a real decoy and used a random key instead.
// A non-zero fallbackCount means privacy is degraded for this ring.
func txBuildRing(realPub crypto.Point32, decoys []DecoyUTXO) ([]crypto.RingMember, int, int, error) {
	return txBuildRingWithEntropy(realPub, decoys, cryptorand.Reader)
}

// txBuildRingWithEntropy makes real-position selection testable without
// weakening production randomness. crypto/rand.Int uses rejection sampling,
// so each slot is equally likely; entropy errors fail closed.
func txBuildRingWithEntropy(realPub crypto.Point32, decoys []DecoyUTXO, entropy io.Reader) ([]crypto.RingMember, int, int, error) {
	if entropy == nil {
		return nil, 0, 0, fmt.Errorf("select real ring position: cryptographic entropy is required")
	}
	position, err := cryptorand.Int(entropy, big.NewInt(int64(crypto.RingSize)))
	if err != nil {
		return nil, 0, 0, fmt.Errorf("select real ring position: %w", err)
	}
	realIdx := int(position.Int64())
	ring := make([]crypto.RingMember, crypto.RingSize)
	seen := map[crypto.Point32]struct{}{realPub: {}}

	di := 0
	fallbackCount := 0
	for i := range ring {
		if i == realIdx {
			continue
		}
		if di < len(decoys) {
			if _, duplicate := seen[decoys[di].OneTimePub]; duplicate {
				return nil, 0, 0, fmt.Errorf("duplicate decoy ring member")
			}
			ring[i] = decoys[di].OneTimePub
			seen[ring[i]] = struct{}{}
			di++
		} else {
			// Phase 1 fallback: not enough real decoys — generate a random key.
			fake, err := crypto.GenerateWalletKeys()
			if err != nil {
				return nil, 0, 0, err
			}
			ring[i] = fake.Spend.Public
			fallbackCount++
		}
	}
	ring[realIdx] = realPub
	return ring, realIdx, fallbackCount, nil
}

// MaxSpendableResult describes the maximum amount that a single Build call
// can actually send, computed with the exact same coin-selection rules that
// Build uses (dedup by OneTimePub, largest-first greedy, ≤8 inputs,
// fee = size × feePerByte with 2 outputs).
type MaxSpendableResult struct {
	// MaxAmount is the largest payment amount (nAPRO) for which
	// Build(MaxAmount, …) succeeds on the current UTXO set.  Zero when
	// nothing is spendable (no UTXOs, or every candidate is dust below fee).
	MaxAmount uint64
	// Fee is the exact fee that Build will charge for MaxAmount.
	Fee uint64
	// InputCount is the number of inputs Build will select for MaxAmount.
	InputCount int
	// SpendableTotal is the sum of all deduplicated UTXO amounts — the
	// theoretical ceiling before fee and the 8-input cap are applied.
	SpendableTotal uint64
	// UTXOCount is the number of UTXOs remaining after OneTimePub dedup.
	UTXOCount int
}

// MaxSpendable computes the maximum sendable amount by replaying Build's
// exact selection algorithm.  It must stay in lockstep with Build: any change
// to selection, dedup, or fee rules there must be mirrored here, otherwise
// "send max" transactions fail with insufficient-funds on the first try.
func (b *TxBuilder) MaxSpendable() MaxSpendableResult {
	// Sort + dedup exactly like Build.
	available := make([]OwnedUTXO, len(b.ownedUTXOs))
	copy(available, b.ownedUTXOs)
	sort.Slice(available, func(i, j int) bool {
		return available[i].Amount > available[j].Amount
	})
	{
		seen := make(map[crypto.Point32]struct{}, len(available))
		uniq := available[:0]
		for _, u := range available {
			if _, dup := seen[u.OneTimePub]; dup {
				continue
			}
			seen[u.OneTimePub] = struct{}{}
			uniq = append(uniq, u)
		}
		available = uniq
	}

	res := MaxSpendableResult{UTXOCount: len(available)}
	for _, u := range available {
		res.SpendableTotal += u.Amount
	}
	if len(available) == 0 {
		return res
	}

	const maxInputs = defaultMaxTxInputs
	limit := len(available)
	if limit > maxInputs {
		limit = maxInputs
	}

	// Candidate amounts: take the k largest inputs and send everything
	// minus the exact fee for k inputs / 2 outputs.  For each candidate,
	// simulate Build's greedy selection to confirm it would succeed —
	// Build stops adding inputs once the rough 1-input fee estimate is
	// covered, so a candidate can select fewer inputs than k and fail the
	// final fee check.  Keep the largest candidate that passes.
	var prefix uint64
	prefixSums := make([]uint64, limit+1)
	for k := 1; k <= limit; k++ {
		prefix += available[k-1].Amount
		prefixSums[k] = prefix
	}
	for k := 1; k <= limit; k++ {
		fee := txEstimateFeeVersion(b.txVersion, k, 2, b.feePerByte)
		if prefixSums[k] <= fee {
			continue
		}
		amount := prefixSums[k] - fee
		selCount, selTotal := simulateGreedySelection(available, amount, b.feePerByte, b.txVersion)
		finalFee := txEstimateFeeVersion(b.txVersion, selCount, 2, b.feePerByte)
		if selTotal >= amount+finalFee && amount > res.MaxAmount {
			res.MaxAmount = amount
			res.Fee = finalFee
			res.InputCount = selCount
		}
	}
	return res
}

// FeeEstimateResult is the outcome of EstimateFeeForAmount — a dry run of
// Build's coin selection for a specific payment amount.
type FeeEstimateResult struct {
	// Fee is the exact fee (nAPRO) Build will charge for this amount.
	Fee uint64
	// InputCount is the number of inputs Build will select.
	InputCount int
	// TxSizeBytes is the estimated serialized size used for the fee.
	TxSizeBytes int
	// Sufficient reports whether the selected inputs cover amount+Fee —
	// i.e. whether Build(amount, …) would succeed on this UTXO set.
	Sufficient bool
	// SpendableTotal is the sum of deduplicated UTXO amounts.
	SpendableTotal uint64
	// UTXOCount is the number of UTXOs remaining after OneTimePub dedup.
	UTXOCount int
}

// EstimateFeeForAmount replays Build's exact selection for a given payment
// amount without constructing a transaction: sort largest-first, dedup by
// OneTimePub, greedy-select against the rough 1-input fee, then recompute the
// fee from the actual selected input count.  It must stay in lockstep with
// Build — any change to selection, dedup, or fee rules there must be mirrored
// here, or wallets will show a different fee than the node charges.
func (b *TxBuilder) EstimateFeeForAmount(amount uint64) FeeEstimateResult {
	// Sort + dedup exactly like Build.
	available := make([]OwnedUTXO, len(b.ownedUTXOs))
	copy(available, b.ownedUTXOs)
	sort.Slice(available, func(i, j int) bool {
		return available[i].Amount > available[j].Amount
	})
	{
		seen := make(map[crypto.Point32]struct{}, len(available))
		uniq := available[:0]
		for _, u := range available {
			if _, dup := seen[u.OneTimePub]; dup {
				continue
			}
			seen[u.OneTimePub] = struct{}{}
			uniq = append(uniq, u)
		}
		available = uniq
	}

	res := FeeEstimateResult{UTXOCount: len(available)}
	for _, u := range available {
		res.SpendableTotal += u.Amount
	}

	selCount, selTotal := simulateGreedySelection(available, amount, b.feePerByte, b.txVersion)
	if selCount < 1 {
		selCount = 1 // a tx always has ≥1 input
	}
	fee := txEstimateFeeVersion(b.txVersion, selCount, 2, b.feePerByte)
	res.Fee = fee
	res.InputCount = selCount
	res.TxSizeBytes = txEstimatedSize(b.txVersion, selCount, 2)
	res.Sufficient = amount <= ^uint64(0)-fee && selTotal >= amount+fee
	return res
}

// simulateGreedySelection replays the greedy input-selection loop from Build
// for a given payment amount and returns the number of inputs it would pick
// and their total.  available must already be sorted largest-first and
// deduplicated by OneTimePub.
func simulateGreedySelection(available []OwnedUTXO, amount, feePerByte uint64, version TxVersion) (int, uint64) {
	const maxInputs = defaultMaxTxInputs
	fee := txEstimateFeeVersion(version, 1, 2, feePerByte)
	// Build rejects an amount that overflows once the initial fee is added.
	if amount > ^uint64(0)-fee {
		return 0, 0
	}
	needed := amount + fee
	var (
		count   int
		totalIn uint64
	)
	for _, u := range available {
		if totalIn >= needed {
			break
		}
		count++
		totalIn += u.Amount
		if count >= maxInputs {
			break
		}
	}
	return count, totalIn
}

// Estimated serialized byte sizes used for fee calculation.
// These mirror the formula in Transaction.Size() (transaction.go).
const (
	// defaultMaxTxInputs bounds inputs per transaction so serialized size stays
	// well under mempool MaxTxSize (100 KB: 32 CLSAG inputs ≈ 57 KB, 32 MLSAG ≈ 73 KB)
	// and fits within the 512-decoy signing pool (32 * 15 = 480 decoys).
	defaultMaxTxInputs = 32
	// txOverheadBytes: version(1) + fee(8) + feeCommit(32).
	txOverheadBytes = 41
	// txBytesPerInput: input body: keyImage(32) + ring(16×32) + amountCommit(32) = 576
	//                  disclosed real index: 1
	//                  v4 MLSAG: c0(32) + keyImage(32) + 3 response vectors
	//                  (3×16×32) + direct link R/S(64) = 1664.
	//                  Total per input: 576 + 1 + 1664 = 2241.
	// Must stay in sync with Transaction.Size() in transaction.go.
	txBytesPerInput = 2241
	// txBytesPerOutput: oneTimePub(32) + txPubKey(32) + amountCommit(32)
	//                   + encAmount(8) + rangeProof(675).
	txBytesPerOutput = 779
)

// ExportedEstimateFee returns the estimated fee in base units for a transaction
// with nInputs inputs and nOutputs outputs at the given feePerByte rate.
// The estimate scales linearly with the number of inputs/outputs and with the
// fee rate, making it suitable for fee-bumping and wallet UI display.
func ExportedEstimateFee(nInputs, nOutputs int, feePerByte uint64) uint64 {
	return feeForCheckedSize(checkedTxSize(nInputs, nOutputs, txBytesPerInput, txBytesPerOutput), feePerByte)
}

// ExportedEstimateFeeForVersion uses the wire format's serialized size,
// including amount-binding proofs when version 13 or 14 is selected.
func ExportedEstimateFeeForVersion(version TxVersion, nInputs, nOutputs int, feePerByte uint64) uint64 {
	return txEstimateFeeVersion(version, nInputs, nOutputs, feePerByte)
}

// txEstimatedSize mirrors Transaction.Size for builder fee convergence.
func txEstimatedSize(version TxVersion, nInputs, nOutputs int) int {
	inputBytes := txBytesPerInput
	if txVersionUsesCLSAG(version) {
		// base input body (576), ordered ring commitments (512), pseudo output
		// (32), compact CLSAG (608).
		inputBytes = 576 + crypto.RingSize*32 + 32 + 608
	}
	outputBytes := txBytesPerOutput
	if txVersionUsesAmountBinding(version) {
		outputBytes += AmountBindingExtraBytesPerOutput
	}
	return checkedTxSize(nInputs, nOutputs, inputBytes, outputBytes)
}

// checkedTxSize returns -1 instead of allowing signed count arithmetic to
// wrap. All byte widths are positive protocol constants supplied above.
func checkedTxSize(nInputs, nOutputs, inputBytes, outputBytes int) int {
	if nInputs < 0 || nOutputs < 0 || nInputs > (math.MaxInt-txOverheadBytes)/inputBytes {
		return -1
	}
	size := txOverheadBytes + nInputs*inputBytes
	if nOutputs > (math.MaxInt-size)/outputBytes {
		return -1
	}
	return size + nOutputs*outputBytes
}

// feeForCheckedSize saturates invalid/overflowing quotes, never wrapping them
// into a smaller payable fee. The builder separately rejects invalid sizes.
func feeForCheckedSize(size int, feePerByte uint64) uint64 {
	if size < 0 {
		return math.MaxUint64
	}
	if feePerByte == 0 {
		feePerByte = 1
	}
	n := uint64(size)
	if n > math.MaxUint64/feePerByte {
		return math.MaxUint64
	}
	return n * feePerByte
}

func txVersionUsesCLSAG(version TxVersion) bool {
	return version == TxVersionCLSAG || version == TxVersionAVM ||
		version == TxVersionAmountBinding || version == TxVersionAVMAmountBinding
}

func txVersionUsesAmountBinding(version TxVersion) bool {
	return version == TxVersionAmountBinding || version == TxVersionAVMAmountBinding
}

func txVersionIsAVM(version TxVersion) bool {
	return version == TxVersionAVM || version == TxVersionAVMAmountBinding
}

func txEstimateFeeVersion(version TxVersion, nInputs, nOutputs int, feePerByte uint64) uint64 {
	return feeForCheckedSize(txEstimatedSize(version, nInputs, nOutputs), feePerByte)
}

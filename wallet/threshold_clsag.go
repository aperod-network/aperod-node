package wallet

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"sort"
	"sync"

	"filippo.io/edwards25519"

	"github.com/aperod/aperod/crypto"
)

// threshold_clsag.go — Real distributed t-of-n threshold CLSAG signing
// (Feldman DKG + 2-round FROST-style bound-nonce distributed signing).
// Neither the dealer nor the signing coordinator ever reconstructs the
// combined spend private key.
//
// Security hardening:
//   - Ownership check: PartialKeyImage, Round1, Round2, and Combine verify
//     RingKeys[RealIdx] == GroupSpendPub + HsScalar*G, preventing arbitrary-
//     point key-image oracle queries.
//   - FROST dual-nonce binding: each signer commits to (d_i, e_i) -> (DL, DR, EL, ER)
//     and derives rho_i = H(sessionID, msg, i, B), computing alpha_i = d_i + rho_i*e_i
//     to defeat ROS / Drijvers parallel-session forgery attacks.
//   - Session digest binding: Round1 binds (d_i, e_i) to the full session digest
//     (including Message, RingKeys, RingCommitments, PseudoOut, RealIdx,
//     SignerIndices, HsScalar, InputBlind, PseudoBlind) so a coordinator cannot
//     substitute session parameters between Round1 and Round2.
//   - Identity-point rejection: DKG Finalize rejects identity GroupSpendPub and
//     challenge derivation rejects identity aggL/aggR (blocks rogue-nonce cancellation).
//
// Legacy Shamir wallets in multisig.go remain untouched for backward-compatible
// recovery; new threshold wallets should use this protocol.

// ThresholdParticipantShare is one participant's private share produced by
// Feldman DKG. Nobody holds the combined spend private key.
type ThresholdParticipantShare struct {
	Index           int
	Threshold       int
	Total           int
	SecretShare     crypto.Scalar32  // s_i = sum_j f_j(i)
	GroupSpendPub   crypto.Point32   // P = sum_j C_{j,0}
	ParticipantPubs []crypto.Point32 // Y_k = s_k * G (index 0..Total-1 for k=1..Total)
	SharedViewPriv  crypto.Scalar32
	SharedViewPub   crypto.Point32
	Network         crypto.NetworkByte
	Address         crypto.Address
}

// DKGCommitment is participant i's Round-1 Feldman polynomial commitment.
type DKGCommitment struct {
	Index       int
	Commitments []crypto.Point32 // C_{i,0} .. C_{i,t-1}
}

// DKGPrivateShare is participant i's private evaluation f_i(toIndex) sent to
// participant toIndex during Round 2 of DKG.
type DKGPrivateShare struct {
	FromIndex int
	ToIndex   int
	Value     crypto.Scalar32
}

// DKGParticipant executes Feldman DKG locally without a trusted dealer.
type DKGParticipant struct {
	index     int
	threshold int
	total     int
	coeffs    []*edwards25519.Scalar
	commits   []crypto.Point32
}

// DKGParticipantState is the serializable local state of an in-progress DKG
// participant, allowing CLI commands to run Round 1 (dkg-init) and Round 2
// (dkg-finalize) in separate OS processes. Callers MUST store this file with
// mode 0600 and delete it immediately after Finalize succeeds.
type DKGParticipantState struct {
	Index       int               `json:"index"`
	Threshold   int               `json:"threshold"`
	Total       int               `json:"total"`
	Coeffs      []crypto.Scalar32 `json:"coeffs"`
	Commitments []crypto.Point32  `json:"commitments"`
}

// ExportState exports the DKG participant's local polynomial coefficients and
// commitments for process-separated CLI execution.
func (d *DKGParticipant) ExportState() DKGParticipantState {
	coeffs := make([]crypto.Scalar32, len(d.coeffs))
	for i, c := range d.coeffs {
		copy(coeffs[i][:], c.Bytes())
	}
	commits := make([]crypto.Point32, len(d.commits))
	copy(commits, d.commits)
	return DKGParticipantState{
		Index:       d.index,
		Threshold:   d.threshold,
		Total:       d.total,
		Coeffs:      coeffs,
		Commitments: commits,
	}
}

// Destroy overwrites this participant's polynomial coefficients and releases
// its in-memory references after the caller has persisted the encrypted state.
func (d *DKGParticipant) Destroy() {
	if d == nil {
		return
	}
	for _, coeff := range d.coeffs {
		if coeff != nil {
			coeff.Set(edwards25519.NewScalar())
		}
	}
	d.coeffs = nil
}

// ImportDKGParticipantState restores a DKGParticipant from exported state and
// verifies that every commitment matches its corresponding polynomial coefficient.
func ImportDKGParticipantState(state DKGParticipantState) (*DKGParticipant, error) {
	if state.Threshold < 2 || state.Total < state.Threshold || state.Index < 1 || state.Index > state.Total {
		return nil, fmt.Errorf("threshold DKG: invalid state params index=%d t=%d n=%d", state.Index, state.Threshold, state.Total)
	}
	if len(state.Coeffs) != state.Threshold || len(state.Commitments) != state.Threshold {
		return nil, fmt.Errorf("threshold DKG: state length mismatch coeffs=%d commits=%d want=%d",
			len(state.Coeffs), len(state.Commitments), state.Threshold)
	}
	coeffs := make([]*edwards25519.Scalar, state.Threshold)
	commits := make([]crypto.Point32, state.Threshold)
	for k := 0; k < state.Threshold; k++ {
		sc, err := crypto.ScalarFromBytes(state.Coeffs[k][:])
		if err != nil {
			return nil, fmt.Errorf("threshold DKG: invalid coeff %d: %w", k, err)
		}
		pt := (&edwards25519.Point{}).ScalarBaseMult(sc)
		var expected crypto.Point32
		copy(expected[:], pt.Bytes())
		if expected != state.Commitments[k] {
			return nil, fmt.Errorf("threshold DKG: commitment %d does not match coefficient", k)
		}
		coeffs[k] = sc
		commits[k] = state.Commitments[k]
	}
	return &DKGParticipant{
		index:     state.Index,
		threshold: state.Threshold,
		total:     state.Total,
		coeffs:    coeffs,
		commits:   commits,
	}, nil
}

// NewDKGParticipant initializes one DKG participant for a t-of-n threshold wallet.
func NewDKGParticipant(index, threshold, total int) (*DKGParticipant, error) {
	if threshold < 2 || total < threshold || index < 1 || index > total {
		return nil, fmt.Errorf("threshold DKG: invalid params index=%d t=%d n=%d", index, threshold, total)
	}
	coeffs := make([]*edwards25519.Scalar, threshold)
	commits := make([]crypto.Point32, threshold)
	for k := 0; k < threshold; k++ {
		s, err := randomEdScalar()
		if err != nil {
			return nil, err
		}
		coeffs[k] = s
		p := (&edwards25519.Point{}).ScalarBaseMult(s)
		copy(commits[k][:], p.Bytes())
	}
	return &DKGParticipant{
		index:     index,
		threshold: threshold,
		total:     total,
		coeffs:    coeffs,
		commits:   commits,
	}, nil
}

// Round1Commitment returns this participant's public Feldman commitments.
func (d *DKGParticipant) Round1Commitment() DKGCommitment {
	out := make([]crypto.Point32, len(d.commits))
	copy(out, d.commits)
	return DKGCommitment{Index: d.index, Commitments: out}
}

// ShareFor evaluates f_i(toIndex) for peer toIndex.
func (d *DKGParticipant) ShareFor(toIndex int) (DKGPrivateShare, error) {
	if toIndex < 1 || toIndex > d.total {
		return DKGPrivateShare{}, fmt.Errorf("threshold DKG: peer index %d out of range", toIndex)
	}
	x := scalarFromInt(toIndex)
	acc := edwards25519.NewScalar()
	for k := d.threshold - 1; k >= 0; k-- {
		acc.Multiply(acc, x)
		acc.Add(acc, d.coeffs[k])
	}
	var out crypto.Scalar32
	copy(out[:], acc.Bytes())
	return DKGPrivateShare{FromIndex: d.index, ToIndex: toIndex, Value: out}, nil
}

// Finalize verifies every received share against the peer's Feldman commitments
// and produces this participant's final ThresholdParticipantShare without any
// party learning the combined spend private key.
func (d *DKGParticipant) Finalize(
	commitments []DKGCommitment,
	receivedShares []DKGPrivateShare,
	sharedViewPriv crypto.Scalar32,
	net crypto.NetworkByte,
) (ThresholdParticipantShare, error) {
	if len(commitments) != d.total || len(receivedShares) != d.total {
		return ThresholdParticipantShare{}, fmt.Errorf("threshold DKG: expected %d commitments and shares", d.total)
	}
	commitByIdx := make(map[int][]crypto.Point32, d.total)
	for _, c := range commitments {
		if c.Index < 1 || c.Index > d.total || len(c.Commitments) != d.threshold {
			return ThresholdParticipantShare{}, fmt.Errorf("threshold DKG: malformed commitment from %d", c.Index)
		}
		if _, dup := commitByIdx[c.Index]; dup {
			return ThresholdParticipantShare{}, fmt.Errorf("threshold DKG: duplicate commitment from %d", c.Index)
		}
		commitByIdx[c.Index] = c.Commitments
	}

	myShare := edwards25519.NewScalar()
	seenFrom := make(map[int]struct{}, d.total)
	for _, sh := range receivedShares {
		if sh.ToIndex != d.index || sh.FromIndex < 1 || sh.FromIndex > d.total {
			return ThresholdParticipantShare{}, fmt.Errorf("threshold DKG: share addressed to wrong participant")
		}
		if _, dup := seenFrom[sh.FromIndex]; dup {
			return ThresholdParticipantShare{}, fmt.Errorf("threshold DKG: duplicate share from %d", sh.FromIndex)
		}
		seenFrom[sh.FromIndex] = struct{}{}
		val, err := crypto.ScalarFromBytes(sh.Value[:])
		if err != nil {
			return ThresholdParticipantShare{}, fmt.Errorf("threshold DKG: invalid share scalar from %d", sh.FromIndex)
		}
		lhs := (&edwards25519.Point{}).ScalarBaseMult(val)
		rhs, err := evalCommitmentPoly(commitByIdx[sh.FromIndex], d.index)
		if err != nil {
			return ThresholdParticipantShare{}, err
		}
		if lhs.Equal(rhs) != 1 {
			return ThresholdParticipantShare{}, fmt.Errorf("threshold DKG: share from %d failed Feldman verification", sh.FromIndex)
		}
		myShare.Add(myShare, val)
	}

	groupPub := edwards25519.NewIdentityPoint()
	for j := 1; j <= d.total; j++ {
		c0, err := crypto.PointFromBytes(commitByIdx[j][0][:])
		if err != nil {
			return ThresholdParticipantShare{}, err
		}
		groupPub.Add(groupPub, c0)
	}
	if groupPub.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return ThresholdParticipantShare{}, fmt.Errorf("threshold DKG: group spend public key is identity")
	}
	var groupPubBytes crypto.Point32
	copy(groupPubBytes[:], groupPub.Bytes())

	partPubs := make([]crypto.Point32, d.total)
	for k := 1; k <= d.total; k++ {
		yk := edwards25519.NewIdentityPoint()
		for j := 1; j <= d.total; j++ {
			pt, err := evalCommitmentPoly(commitByIdx[j], k)
			if err != nil {
				return ThresholdParticipantShare{}, err
			}
			yk.Add(yk, pt)
		}
		if yk.Equal(edwards25519.NewIdentityPoint()) == 1 {
			return ThresholdParticipantShare{}, fmt.Errorf("threshold DKG: participant %d public share is identity", k)
		}
		copy(partPubs[k-1][:], yk.Bytes())
	}

	viewPub, err := crypto.PublicKeyFromPrivate(sharedViewPriv)
	if err != nil {
		return ThresholdParticipantShare{}, fmt.Errorf("threshold DKG: invalid shared view key: %w", err)
	}
	var secretBytes crypto.Scalar32
	copy(secretBytes[:], myShare.Bytes())

	for k := range d.coeffs {
		d.coeffs[k].Set(edwards25519.NewScalar())
	}

	return ThresholdParticipantShare{
		Index:           d.index,
		Threshold:       d.threshold,
		Total:           d.total,
		SecretShare:     secretBytes,
		GroupSpendPub:   groupPubBytes,
		ParticipantPubs: partPubs,
		SharedViewPriv:  sharedViewPriv,
		SharedViewPub:   viewPub,
		Network:         net,
		Address:         crypto.EncodeAddress(net, groupPubBytes, viewPub),
	}, nil
}

// ─── Distributed 2-Round FROST-Bound Threshold CLSAG Signing ─────────────────

// ThresholdCLSAGSession binds one signing session to its exact transaction
// message, ring, commitments, pseudo-output, stealth tweak H_s, and signer set.
type ThresholdCLSAGSession struct {
	SessionID       crypto.Hash32
	SignerIndices   []int // distinct indices in [1..Total], len == threshold
	Message         crypto.Hash32
	RingKeys        []crypto.Point32
	RingCommitments []crypto.Commitment
	PseudoOut       crypto.Commitment
	RealIdx         int
	HsScalar        crypto.Scalar32    // H_s(rV) derived from shared view key
	InputBlind      crypto.BlindFactor // input commitment blind
	PseudoBlind     crypto.BlindFactor // pseudo-output blind
}

// ThresholdPartialKeyImage is one signer's Lagrange-weighted partial key image
// plus a DLEQ proof binding it to their DKG public share Y_i.
type ThresholdPartialKeyImage struct {
	Index     int
	PartialKI crypto.KeyImage
	DLEQProof crypto.KeyImageDLEQProof
}

// ThresholdRound1Commitment is one signer's FROST-style dual-nonce commitment
// (DL=d*G, DR=d*Hp, EL=e*G, ER=e*Hp) for a single signing session.
type ThresholdRound1Commitment struct {
	Index int
	DL    crypto.Point32
	DR    crypto.Point32
	EL    crypto.Point32
	ER    crypto.Point32
}

// ThresholdRound2Share is one signer's partial CLSAG response at realIdx.
type ThresholdRound2Share struct {
	Index    int
	Response crypto.Scalar32
}

type pendingThresholdNonce struct {
	d             *edwards25519.Scalar
	e             *edwards25519.Scalar
	bindingDigest crypto.Hash32
}

// ThresholdPendingNonceState is the serializable single-use dual-nonce state
// persisted between Round 1 and Round 2 when CLI signing runs across separate
// OS processes. Callers MUST store it with 0600 permissions, prevent duplicate
// session IDs, and delete it BEFORE calling Round2WithState.
type ThresholdPendingNonceState struct {
	SessionID     crypto.Hash32   `json:"session_id"`
	Index         int             `json:"index"`
	D             crypto.Scalar32 `json:"d"`
	E             crypto.Scalar32 `json:"e"`
	BindingDigest crypto.Hash32   `json:"binding_digest"`
}

// Round1WithState executes Round 1 and also returns the single-use dual-nonce
// state for process-separated CLI signing. The in-memory nonce entry is cleared
// after export so it cannot be reused within the same process.
func (s *ThresholdCLSAGSigner) Round1WithState(session ThresholdCLSAGSession) (ThresholdRound1Commitment, ThresholdPendingNonceState, error) {
	comm, err := s.Round1(session)
	if err != nil {
		return ThresholdRound1Commitment{}, ThresholdPendingNonceState{}, err
	}
	s.mu.Lock()
	entry := s.pendingNonce[session.SessionID]
	delete(s.pendingNonce, session.SessionID)
	s.mu.Unlock()

	var state ThresholdPendingNonceState
	state.SessionID = session.SessionID
	state.Index = s.share.Index
	state.BindingDigest = entry.bindingDigest
	copy(state.D[:], entry.d.Bytes())
	copy(state.E[:], entry.e.Bytes())
	entry.d.Set(edwards25519.NewScalar())
	entry.e.Set(edwards25519.NewScalar())
	return comm, state, nil
}

// Round1CommitmentFromState reconstructs the public Round 1 commitment from an
// already-persisted nonce state. It never generates or stores fresh nonces.
func (s *ThresholdCLSAGSigner) Round1CommitmentFromState(
	session ThresholdCLSAGSession,
	state ThresholdPendingNonceState,
) (ThresholdRound1Commitment, error) {
	if state.SessionID != session.SessionID {
		return ThresholdRound1Commitment{}, fmt.Errorf("threshold CLSAG: nonce state session mismatch")
	}
	if state.Index != s.share.Index {
		return ThresholdRound1Commitment{}, fmt.Errorf("threshold CLSAG: nonce state participant index mismatch")
	}
	if err := validateThresholdSessionForSigner(session, s.share.Threshold, s.share.Total, s.share.Index, true); err != nil {
		return ThresholdRound1Commitment{}, err
	}
	if err := verifyThresholdOwnership(session, s.share.GroupSpendPub); err != nil {
		return ThresholdRound1Commitment{}, err
	}
	if digest := thresholdSessionDigest(session); digest != state.BindingDigest {
		return ThresholdRound1Commitment{}, fmt.Errorf("threshold CLSAG: session parameters changed since Round 1")
	}
	d, err := crypto.ScalarFromBytes(state.D[:])
	if err != nil {
		return ThresholdRound1Commitment{}, fmt.Errorf("threshold CLSAG: invalid pending nonce d: %w", err)
	}
	defer d.Set(edwards25519.NewScalar())
	e, err := crypto.ScalarFromBytes(state.E[:])
	if err != nil {
		return ThresholdRound1Commitment{}, fmt.Errorf("threshold CLSAG: invalid pending nonce e: %w", err)
	}
	defer e.Set(edwards25519.NewScalar())

	hpReal := crypto.HashToCurvePoint(session.RingKeys[session.RealIdx][:])
	dlPt := (&edwards25519.Point{}).ScalarBaseMult(d)
	drPt := (&edwards25519.Point{}).ScalarMult(d, hpReal)
	elPt := (&edwards25519.Point{}).ScalarBaseMult(e)
	erPt := (&edwards25519.Point{}).ScalarMult(e, hpReal)
	var comm ThresholdRound1Commitment
	comm.Index = s.share.Index
	copy(comm.DL[:], dlPt.Bytes())
	copy(comm.DR[:], drPt.Bytes())
	copy(comm.EL[:], elPt.Bytes())
	copy(comm.ER[:], erPt.Bytes())
	return comm, nil
}

// Round2WithState executes Round 2 using a previously exported single-use
// dual-nonce state from Round1WithState. The caller's state scalars are zeroed
// before returning regardless of outcome.
func (s *ThresholdCLSAGSigner) Round2WithState(
	session ThresholdCLSAGSession,
	state *ThresholdPendingNonceState,
	partialKIs []ThresholdPartialKeyImage,
	round1s []ThresholdRound1Commitment,
	decoyResponses [][32]byte,
) (ThresholdRound2Share, error) {
	if state == nil {
		return ThresholdRound2Share{}, fmt.Errorf("threshold CLSAG: missing pending nonce state")
	}
	defer func() {
		clear(state.D[:])
		clear(state.E[:])
	}()
	if state.SessionID != session.SessionID {
		return ThresholdRound2Share{}, fmt.Errorf("threshold CLSAG: nonce state session mismatch")
	}
	if state.Index != s.share.Index {
		return ThresholdRound2Share{}, fmt.Errorf("threshold CLSAG: nonce state participant index mismatch")
	}
	dScalar, err := crypto.ScalarFromBytes(state.D[:])
	if err != nil {
		return ThresholdRound2Share{}, fmt.Errorf("threshold CLSAG: invalid pending nonce d: %w", err)
	}
	eScalar, err := crypto.ScalarFromBytes(state.E[:])
	if err != nil {
		dScalar.Set(edwards25519.NewScalar())
		return ThresholdRound2Share{}, fmt.Errorf("threshold CLSAG: invalid pending nonce e: %w", err)
	}

	s.mu.Lock()
	if _, used := s.usedSessions[session.SessionID]; used {
		s.mu.Unlock()
		dScalar.Set(edwards25519.NewScalar())
		eScalar.Set(edwards25519.NewScalar())
		return ThresholdRound2Share{}, fmt.Errorf("threshold CLSAG: session %x already completed (nonce reuse forbidden)", session.SessionID[:8])
	}
	s.pendingNonce[session.SessionID] = &pendingThresholdNonce{
		d:             dScalar,
		e:             eScalar,
		bindingDigest: state.BindingDigest,
	}
	s.mu.Unlock()

	return s.Round2(session, partialKIs, round1s, decoyResponses)
}

// ThresholdCLSAGSigner is a participant's stateful local signing engine. It
// enforces single-use dual nonces bound to the full session digest and
// independently verifies ownership and the entire CLSAG transcript.
type ThresholdCLSAGSigner struct {
	mu           sync.Mutex
	share        ThresholdParticipantShare
	pendingNonce map[crypto.Hash32]*pendingThresholdNonce
	usedSessions map[crypto.Hash32]struct{}
}

// NewThresholdCLSAGSigner creates a local signer for one DKG participant share.
func NewThresholdCLSAGSigner(share ThresholdParticipantShare) *ThresholdCLSAGSigner {
	return &ThresholdCLSAGSigner{
		share:        share,
		pendingNonce: make(map[crypto.Hash32]*pendingThresholdNonce),
		usedSessions: make(map[crypto.Hash32]struct{}),
	}
}

// Destroy erases this signer's local secret share and any pending nonce
// scalars. Callers that create a signer for one operation should defer it.
func (s *ThresholdCLSAGSigner) Destroy() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, pending := range s.pendingNonce {
		if pending != nil {
			if pending.d != nil {
				pending.d.Set(edwards25519.NewScalar())
			}
			if pending.e != nil {
				pending.e.Set(edwards25519.NewScalar())
			}
		}
		delete(s.pendingNonce, id)
	}
	clear(s.share.SecretShare[:])
	clear(s.share.SharedViewPriv[:])
}

// AggregateThresholdKeyImage verifies every participant's partial key image
// DLEQ proof and returns the combined key image I = H_s*H_p(P_real) + sum(I_i)
// so callers can populate tx.Inputs[0].KeyImage and compute tx.Hash() BEFORE
// starting Round1 (allowing Round1 to bind the exact transaction Message).
func AggregateThresholdKeyImage(
	session ThresholdCLSAGSession,
	groupSpendPub crypto.Point32,
	participantPubs []crypto.Point32,
	partialKIs []ThresholdPartialKeyImage,
) (crypto.KeyImage, error) {
	if err := validateThresholdSessionBasic(session, len(participantPubs), false); err != nil {
		return crypto.KeyImage{}, err
	}
	if err := verifyThresholdOwnership(session, groupSpendPub); err != nil {
		return crypto.KeyImage{}, err
	}
	ki, _, err := aggregateThresholdKeyImageInternal(session, participantPubs, partialKIs)
	return ki, err
}

// PartialKeyImage computes this signer's Lagrange-weighted partial key image
// I_i = (lambda_i * s_i) * H_p(P_real) with a DLEQ proof against Y_i = (lambda_i * s_i) * G.
// It refuses to sign unless RingKeys[RealIdx] == GroupSpendPub + HsScalar*G.
func (s *ThresholdCLSAGSigner) PartialKeyImage(session ThresholdCLSAGSession) (ThresholdPartialKeyImage, error) {
	if err := validateThresholdSessionForSigner(session, s.share.Threshold, s.share.Total, s.share.Index, false); err != nil {
		return ThresholdPartialKeyImage{}, err
	}
	if err := verifyThresholdOwnership(session, s.share.GroupSpendPub); err != nil {
		return ThresholdPartialKeyImage{}, err
	}
	lambda, err := thresholdLagrangeCoeff(s.share.Index, session.SignerIndices)
	if err != nil {
		return ThresholdPartialKeyImage{}, err
	}
	shareScalar, err := crypto.ScalarFromBytes(s.share.SecretShare[:])
	if err != nil {
		return ThresholdPartialKeyImage{}, err
	}
	weighted := edwards25519.NewScalar().Multiply(lambda, shareScalar)
	weightedPubPt := (&edwards25519.Point{}).ScalarBaseMult(weighted)
	var weightedPub crypto.Point32
	copy(weightedPub[:], weightedPubPt.Bytes())

	hpReal := crypto.HashToCurvePoint(session.RingKeys[session.RealIdx][:])
	partialKIPt := (&edwards25519.Point{}).ScalarMult(weighted, hpReal)
	var partialKI crypto.KeyImage
	copy(partialKI[:], partialKIPt.Bytes())

	proof, err := proveThresholdKeyImageDLEQ(weighted, weightedPub, session.RingKeys[session.RealIdx], partialKI, session.SessionID)
	weighted.Set(edwards25519.NewScalar())
	if err != nil {
		return ThresholdPartialKeyImage{}, err
	}
	return ThresholdPartialKeyImage{
		Index:     s.share.Index,
		PartialKI: partialKI,
		DLEQProof: proof,
	}, nil
}

// Round1 generates fresh single-use FROST dual nonces (d_i, e_i) bound to the
// complete session digest (including Message, RingKeys, RingCommitments,
// PseudoOut, RealIdx, SignerIndices, and ownership of RingKeys[RealIdx]).
func (s *ThresholdCLSAGSigner) Round1(session ThresholdCLSAGSession) (ThresholdRound1Commitment, error) {
	if err := validateThresholdSessionForSigner(session, s.share.Threshold, s.share.Total, s.share.Index, true); err != nil {
		return ThresholdRound1Commitment{}, err
	}
	if err := verifyThresholdOwnership(session, s.share.GroupSpendPub); err != nil {
		return ThresholdRound1Commitment{}, err
	}
	digest := thresholdSessionDigest(session)

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, used := s.usedSessions[session.SessionID]; used {
		return ThresholdRound1Commitment{}, fmt.Errorf("threshold CLSAG: session %x already completed (nonce reuse forbidden)", session.SessionID[:8])
	}
	if _, pending := s.pendingNonce[session.SessionID]; pending {
		return ThresholdRound1Commitment{}, fmt.Errorf("threshold CLSAG: round 1 already started for session %x", session.SessionID[:8])
	}
	d, err := randomEdScalar()
	if err != nil {
		return ThresholdRound1Commitment{}, err
	}
	e, err := randomEdScalar()
	if err != nil {
		d.Set(edwards25519.NewScalar())
		return ThresholdRound1Commitment{}, err
	}
	hpReal := crypto.HashToCurvePoint(session.RingKeys[session.RealIdx][:])
	dlPt := (&edwards25519.Point{}).ScalarBaseMult(d)
	drPt := (&edwards25519.Point{}).ScalarMult(d, hpReal)
	elPt := (&edwards25519.Point{}).ScalarBaseMult(e)
	erPt := (&edwards25519.Point{}).ScalarMult(e, hpReal)

	var comm ThresholdRound1Commitment
	comm.Index = s.share.Index
	copy(comm.DL[:], dlPt.Bytes())
	copy(comm.DR[:], drPt.Bytes())
	copy(comm.EL[:], elPt.Bytes())
	copy(comm.ER[:], erPt.Bytes())

	s.pendingNonce[session.SessionID] = &pendingThresholdNonce{
		d:             d,
		e:             e,
		bindingDigest: digest,
	}
	return comm, nil
}

// Round2 verifies ownership and exact session-digest match against Round1,
// independently verifies all partial key images, Round-1 commitments, FROST
// binding factors rho_i, and decoy responses, recomputes c_real locally,
// produces this signer's partial response, and immediately erases (d_i, e_i).
func (s *ThresholdCLSAGSigner) Round2(
	session ThresholdCLSAGSession,
	partialKIs []ThresholdPartialKeyImage,
	round1s []ThresholdRound1Commitment,
	decoyResponses [][32]byte,
) (ThresholdRound2Share, error) {
	if err := validateThresholdSessionForSigner(session, s.share.Threshold, s.share.Total, s.share.Index, true); err != nil {
		return ThresholdRound2Share{}, err
	}
	if err := verifyThresholdOwnership(session, s.share.GroupSpendPub); err != nil {
		return ThresholdRound2Share{}, err
	}
	digest := thresholdSessionDigest(session)

	s.mu.Lock()
	entry, ok := s.pendingNonce[session.SessionID]
	if !ok {
		s.mu.Unlock()
		return ThresholdRound2Share{}, fmt.Errorf("threshold CLSAG: no pending nonce for session %x", session.SessionID[:8])
	}
	// Consume nonce immediately so even a mismatch or error cannot allow reuse.
	delete(s.pendingNonce, session.SessionID)
	s.usedSessions[session.SessionID] = struct{}{}
	s.mu.Unlock()
	defer func() {
		entry.d.Set(edwards25519.NewScalar())
		entry.e.Set(edwards25519.NewScalar())
	}()

	if entry.bindingDigest != digest {
		return ThresholdRound2Share{}, fmt.Errorf("threshold CLSAG: session parameters mutated between Round1 and Round2")
	}

	_, _, muP, _, cReal, _, bindingFactors, err := computeThresholdCLSAGChallenge(
		session, s.share.GroupSpendPub, s.share.ParticipantPubs, partialKIs, round1s, decoyResponses,
	)
	if err != nil {
		return ThresholdRound2Share{}, err
	}
	rho := bindingFactors[s.share.Index]
	if rho == nil {
		return ThresholdRound2Share{}, fmt.Errorf("threshold CLSAG: missing binding factor for signer %d", s.share.Index)
	}
	// alpha_i = d_i + rho_i * e_i
	alpha := edwards25519.NewScalar().MultiplyAdd(rho, entry.e, entry.d)
	defer alpha.Set(edwards25519.NewScalar())

	lambda, err := thresholdLagrangeCoeff(s.share.Index, session.SignerIndices)
	if err != nil {
		return ThresholdRound2Share{}, err
	}
	shareScalar, err := crypto.ScalarFromBytes(s.share.SecretShare[:])
	if err != nil {
		return ThresholdRound2Share{}, err
	}
	// partial_s_i = alpha_i - c_real * muP * (lambda_i * s_i)
	weightedShare := edwards25519.NewScalar().Multiply(lambda, shareScalar)
	term := edwards25519.NewScalar().Multiply(cReal, muP)
	term.Multiply(term, weightedShare)
	resp := edwards25519.NewScalar().Subtract(alpha, term)
	weightedShare.Set(edwards25519.NewScalar())
	var respBytes crypto.Scalar32
	copy(respBytes[:], resp.Bytes())
	return ThresholdRound2Share{Index: s.share.Index, Response: respBytes}, nil
}

// CombineThresholdCLSAG aggregates the threshold partial key images, FROST
// Round-1 commitments, decoy responses, and Round-2 partial responses into a
// standard crypto.CLSAGSignature and verifies it before returning.
func CombineThresholdCLSAG(
	session ThresholdCLSAGSession,
	groupSpendPub crypto.Point32,
	participantPubs []crypto.Point32,
	partialKIs []ThresholdPartialKeyImage,
	round1s []ThresholdRound1Commitment,
	decoyResponses [][32]byte,
	round2s []ThresholdRound2Share,
) (*crypto.CLSAGSignature, error) {
	if err := validateThresholdSessionBasic(session, len(participantPubs), true); err != nil {
		return nil, err
	}
	if len(round2s) != len(session.SignerIndices) {
		return nil, fmt.Errorf("threshold CLSAG combine: expected %d partial responses, got %d",
			len(session.SignerIndices), len(round2s))
	}
	ki, dBytes, muP, muC, cReal, c0, _, err := computeThresholdCLSAGChallenge(
		session, groupSpendPub, participantPubs, partialKIs, round1s, decoyResponses,
	)
	if err != nil {
		return nil, err
	}

	seen := make(map[int]struct{}, len(round2s))
	sReal := edwards25519.NewScalar()
	for _, r2 := range round2s {
		if !containsInt(session.SignerIndices, r2.Index) {
			return nil, fmt.Errorf("threshold CLSAG combine: unexpected signer %d", r2.Index)
		}
		if _, dup := seen[r2.Index]; dup {
			return nil, fmt.Errorf("threshold CLSAG combine: duplicate response from signer %d", r2.Index)
		}
		seen[r2.Index] = struct{}{}
		part, err := crypto.ScalarFromBytes(r2.Response[:])
		if err != nil {
			return nil, fmt.Errorf("threshold CLSAG combine: invalid scalar from signer %d", r2.Index)
		}
		sReal.Add(sReal, part)
	}

	hs, err := crypto.ScalarFromBytes(session.HsScalar[:])
	if err != nil {
		return nil, fmt.Errorf("threshold CLSAG combine: invalid HsScalar: %w", err)
	}
	inBlind, err := crypto.ScalarFromBytes(session.InputBlind[:])
	if err != nil {
		return nil, fmt.Errorf("threshold CLSAG combine: invalid InputBlind: %w", err)
	}
	outBlind, err := crypto.ScalarFromBytes(session.PseudoBlind[:])
	if err != nil {
		return nil, fmt.Errorf("threshold CLSAG combine: invalid PseudoBlind: %w", err)
	}
	z := edwards25519.NewScalar().Subtract(inBlind, outBlind)
	pubWitness := edwards25519.NewScalar().Multiply(muP, hs)
	pubWitness.MultiplyAdd(muC, z, pubWitness)
	sReal.Subtract(sReal, edwards25519.NewScalar().Multiply(cReal, pubWitness))

	sig := &crypto.CLSAGSignature{
		S:        make([][32]byte, crypto.RingSize),
		KeyImage: ki,
		D:        dBytes,
	}
	copy(sig.C1[:], c0.Bytes())
	for i := 0; i < crypto.RingSize; i++ {
		if i == session.RealIdx {
			copy(sig.S[i][:], sReal.Bytes())
		} else {
			sig.S[i] = decoyResponses[i]
		}
	}
	ok, err := crypto.CLSAGVerify(session.Message, session.RingKeys, session.RingCommitments, session.PseudoOut, sig)
	if err != nil || !ok {
		return nil, fmt.Errorf("threshold CLSAG combine: assembled signature failed verification (err=%v)", err)
	}
	return sig, nil
}

// GenerateThresholdDecoyResponses creates random decoy responses for all ring
// slots except realIdx.
func GenerateThresholdDecoyResponses(realIdx int) ([][32]byte, error) {
	if realIdx < 0 || realIdx >= crypto.RingSize {
		return nil, fmt.Errorf("threshold CLSAG: realIdx %d out of range", realIdx)
	}
	out := make([][32]byte, crypto.RingSize)
	for i := 0; i < crypto.RingSize; i++ {
		if i == realIdx {
			continue
		}
		s, err := randomEdScalar()
		if err != nil {
			return nil, err
		}
		copy(out[i][:], s.Bytes())
	}
	return out, nil
}

// ─── Internal helpers ─────────────────────────────────────────────────────────

func verifyThresholdOwnership(session ThresholdCLSAGSession, groupSpendPub crypto.Point32) error {
	if len(session.RingKeys) != crypto.RingSize || session.RealIdx < 0 || session.RealIdx >= crypto.RingSize {
		return fmt.Errorf("threshold CLSAG: invalid ring dimensions")
	}
	groupPt, err := crypto.PointFromBytes(groupSpendPub[:])
	if err != nil || groupPt.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return fmt.Errorf("threshold CLSAG: invalid group spend public key")
	}
	hs, err := crypto.ScalarFromBytes(session.HsScalar[:])
	if err != nil {
		return fmt.Errorf("threshold CLSAG: invalid HsScalar: %w", err)
	}
	expected := new(edwards25519.Point).Add(
		(&edwards25519.Point{}).ScalarBaseMult(hs),
		groupPt,
	)
	ringPt, err := crypto.PointFromBytes(session.RingKeys[session.RealIdx][:])
	if err != nil {
		return fmt.Errorf("threshold CLSAG: invalid ring key at realIdx: %w", err)
	}
	if expected.Equal(ringPt) != 1 {
		return fmt.Errorf("threshold CLSAG: ring key at realIdx is not owned by this threshold wallet")
	}
	return nil
}

func thresholdSessionDigest(session ThresholdCLSAGSession) crypto.Hash32 {
	sorted := append([]int(nil), session.SignerIndices...)
	sort.Ints(sorted)
	parts := [][]byte{
		[]byte("aperod/threshold-clsag/session-bind/v1"),
		session.SessionID[:],
		session.Message[:],
		session.PseudoOut[:],
		session.HsScalar[:],
		session.InputBlind[:],
		session.PseudoBlind[:],
	}
	var idxBuf [4]byte
	binary.BigEndian.PutUint32(idxBuf[:], uint32(session.RealIdx)) // #nosec G115 -- RealIdx validated in [0, RingSize)
	parts = append(parts, idxBuf[:])
	for _, sIdx := range sorted {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(sIdx)) // #nosec G115 -- sIdx validated in [1, total]
		parts = append(parts, b[:])
	}
	for i := range session.RingKeys {
		parts = append(parts, session.RingKeys[i][:])
	}
	for i := range session.RingCommitments {
		parts = append(parts, session.RingCommitments[i][:])
	}
	return crypto.HashBytes(parts...)
}

func aggregateThresholdKeyImageInternal(
	session ThresholdCLSAGSession,
	participantPubs []crypto.Point32,
	partialKIs []ThresholdPartialKeyImage,
) (crypto.KeyImage, *edwards25519.Point, error) {
	if len(partialKIs) != len(session.SignerIndices) {
		return crypto.KeyImage{}, nil, fmt.Errorf("threshold CLSAG: expected %d partial key images, got %d",
			len(session.SignerIndices), len(partialKIs))
	}
	hs, err := crypto.ScalarFromBytes(session.HsScalar[:])
	if err != nil {
		return crypto.KeyImage{}, nil, err
	}
	hpReal := crypto.HashToCurvePoint(session.RingKeys[session.RealIdx][:])
	aggI := (&edwards25519.Point{}).ScalarMult(hs, hpReal)
	seenKI := make(map[int]struct{}, len(partialKIs))
	for _, pki := range partialKIs {
		if !containsInt(session.SignerIndices, pki.Index) || pki.Index < 1 || pki.Index > len(participantPubs) {
			return crypto.KeyImage{}, nil, fmt.Errorf("threshold CLSAG: invalid signer %d in partial KI", pki.Index)
		}
		if _, dup := seenKI[pki.Index]; dup {
			return crypto.KeyImage{}, nil, fmt.Errorf("threshold CLSAG: duplicate partial KI from %d", pki.Index)
		}
		seenKI[pki.Index] = struct{}{}
		lambda, err := thresholdLagrangeCoeff(pki.Index, session.SignerIndices)
		if err != nil {
			return crypto.KeyImage{}, nil, err
		}
		yi, err := crypto.PointFromBytes(participantPubs[pki.Index-1][:])
		if err != nil {
			return crypto.KeyImage{}, nil, err
		}
		weightedPubPt := (&edwards25519.Point{}).ScalarMult(lambda, yi)
		var weightedPub crypto.Point32
		copy(weightedPub[:], weightedPubPt.Bytes())
		if err := verifyThresholdKeyImageDLEQ(weightedPub, session.RingKeys[session.RealIdx], pki.PartialKI, session.SessionID, pki.DLEQProof); err != nil {
			return crypto.KeyImage{}, nil, fmt.Errorf("threshold CLSAG: signer %d partial KI DLEQ failed: %w", pki.Index, err)
		}
		pt, err := crypto.PointFromBytes(pki.PartialKI[:])
		if err != nil {
			return crypto.KeyImage{}, nil, err
		}
		aggI.Add(aggI, pt)
	}
	if aggI.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return crypto.KeyImage{}, nil, fmt.Errorf("threshold CLSAG: aggregated key image is identity")
	}
	var ki crypto.KeyImage
	copy(ki[:], aggI.Bytes())
	return ki, aggI, nil
}

func computeThresholdCLSAGChallenge(
	session ThresholdCLSAGSession,
	groupSpendPub crypto.Point32,
	participantPubs []crypto.Point32,
	partialKIs []ThresholdPartialKeyImage,
	round1s []ThresholdRound1Commitment,
	decoyResponses [][32]byte,
) (
	ki crypto.KeyImage,
	dBytes crypto.Point32,
	muP, muC, cReal, c0 *edwards25519.Scalar,
	bindingFactors map[int]*edwards25519.Scalar,
	err error,
) {
	if err := validateThresholdSessionBasic(session, len(participantPubs), true); err != nil {
		return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, err
	}
	if err := verifyThresholdOwnership(session, groupSpendPub); err != nil {
		return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, err
	}
	if len(decoyResponses) != crypto.RingSize {
		return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, fmt.Errorf("threshold CLSAG: invalid decoy count")
	}
	if len(round1s) != len(session.SignerIndices) {
		return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, fmt.Errorf("threshold CLSAG: missing round-1 commitments")
	}

	ki, aggI, err := aggregateThresholdKeyImageInternal(session, participantPubs, partialKIs)
	if err != nil {
		return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, err
	}

	hpReal := crypto.HashToCurvePoint(session.RingKeys[session.RealIdx][:])
	inBlind, err := crypto.ScalarFromBytes(session.InputBlind[:])
	if err != nil {
		return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, err
	}
	outBlind, err := crypto.ScalarFromBytes(session.PseudoBlind[:])
	if err != nil {
		return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, err
	}
	z := edwards25519.NewScalar().Subtract(inBlind, outBlind)
	D := (&edwards25519.Point{}).ScalarMult(z, hpReal)
	copy(dBytes[:], D.Bytes())

	// Canonicalize Round-1 commitments by signer index to compute FROST binding list B.
	sortedR1 := append([]ThresholdRound1Commitment(nil), round1s...)
	sort.Slice(sortedR1, func(i, j int) bool { return sortedR1[i].Index < sortedR1[j].Index })

	identity := edwards25519.NewIdentityPoint()
	seenR1 := make(map[int]struct{}, len(sortedR1))
	bindList := make([]byte, 0, len(sortedR1)*(4+4*32))
	for _, r1 := range sortedR1 {
		if !containsInt(session.SignerIndices, r1.Index) {
			return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, fmt.Errorf("threshold CLSAG: unexpected signer %d in round 1", r1.Index)
		}
		if _, dup := seenR1[r1.Index]; dup {
			return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, fmt.Errorf("threshold CLSAG: duplicate round 1 from %d", r1.Index)
		}
		seenR1[r1.Index] = struct{}{}
		for _, ptBytes := range []crypto.Point32{r1.DL, r1.DR, r1.EL, r1.ER} {
			pt, pErr := crypto.PointFromBytes(ptBytes[:])
			if pErr != nil || pt.Equal(identity) == 1 {
				return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, fmt.Errorf("threshold CLSAG: invalid nonce commitment from signer %d", r1.Index)
			}
		}
		var ib [4]byte
		binary.BigEndian.PutUint32(ib[:], uint32(r1.Index)) // #nosec G115 -- r1.Index validated in [1, total]
		bindList = append(bindList, ib[:]...)
		bindList = append(bindList, r1.DL[:]...)
		bindList = append(bindList, r1.DR[:]...)
		bindList = append(bindList, r1.EL[:]...)
		bindList = append(bindList, r1.ER[:]...)
	}

	// Derive per-signer FROST binding factor rho_i and aggregate L = sum(DL_i + rho_i*EL_i), R = sum(DR_i + rho_i*ER_i).
	bindingFactors = make(map[int]*edwards25519.Scalar, len(sortedR1))
	aggL := edwards25519.NewIdentityPoint()
	aggR := edwards25519.NewIdentityPoint()
	for _, r1 := range sortedR1 {
		rho := thresholdFROSTBindingFactor(session.SessionID, session.Message, r1.Index, bindList)
		bindingFactors[r1.Index] = rho
		dl, _ := crypto.PointFromBytes(r1.DL[:])
		dr, _ := crypto.PointFromBytes(r1.DR[:])
		el, _ := crypto.PointFromBytes(r1.EL[:])
		er, _ := crypto.PointFromBytes(r1.ER[:])
		li := new(edwards25519.Point).Add(dl, (&edwards25519.Point{}).ScalarMult(rho, el))
		ri := new(edwards25519.Point).Add(dr, (&edwards25519.Point{}).ScalarMult(rho, er))
		aggL.Add(aggL, li)
		aggR.Add(aggR, ri)
	}
	if aggL.Equal(identity) == 1 || aggR.Equal(identity) == 1 {
		return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, fmt.Errorf("threshold CLSAG: aggregated nonce commitment is identity (rogue-nonce cancellation)")
	}

	muP = thresholdCLSAGHash("Aperod/CLSAG/v1/muP", session.Message, session.RingKeys, session.RingCommitments, session.PseudoOut, ki, dBytes, -1, nil, nil)
	muC = thresholdCLSAGHash("Aperod/CLSAG/v1/muC", session.Message, session.RingKeys, session.RingCommitments, session.PseudoOut, ki, dBytes, -1, nil, nil)
	pseudoPt, err := crypto.PointFromBytes(session.PseudoOut[:])
	if err != nil {
		return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, err
	}
	w := make([]*edwards25519.Point, crypto.RingSize)
	for i := 0; i < crypto.RingSize; i++ {
		kPt, err := crypto.PointFromBytes(session.RingKeys[i][:])
		if err != nil {
			return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, err
		}
		cPt, err := crypto.PointFromBytes(session.RingCommitments[i][:])
		if err != nil {
			return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, err
		}
		diff := (&edwards25519.Point{}).Subtract(cPt, pseudoPt)
		w[i] = new(edwards25519.Point).Add(
			new(edwards25519.Point).ScalarMult(muP, kPt),
			new(edwards25519.Point).ScalarMult(muC, diff),
		)
	}
	J := new(edwards25519.Point).Add(
		new(edwards25519.Point).ScalarMult(muP, aggI),
		new(edwards25519.Point).ScalarMult(muC, D),
	)

	c := make([]*edwards25519.Scalar, crypto.RingSize+1)
	nextIdx := func(i int) int { return (i + 1) % crypto.RingSize }
	c[nextIdx(session.RealIdx)] = thresholdCLSAGHash(
		"Aperod/CLSAG/v1/challenge", session.Message, session.RingKeys, session.RingCommitments, session.PseudoOut, ki, dBytes, session.RealIdx, aggL, aggR,
	)
	for offset := 1; offset < crypto.RingSize; offset++ {
		i := (session.RealIdx + offset) % crypto.RingSize
		si, err := crypto.ScalarFromBytes(decoyResponses[i][:])
		if err != nil {
			return crypto.KeyImage{}, crypto.Point32{}, nil, nil, nil, nil, nil, fmt.Errorf("threshold CLSAG: invalid decoy response %d", i)
		}
		l := new(edwards25519.Point).Add(
			(&edwards25519.Point{}).ScalarBaseMult(si),
			(&edwards25519.Point{}).ScalarMult(c[i], w[i]),
		)
		r := new(edwards25519.Point).Add(
			(&edwards25519.Point{}).ScalarMult(si, crypto.HashToCurvePoint(session.RingKeys[i][:])),
			(&edwards25519.Point{}).ScalarMult(c[i], J),
		)
		c[nextIdx(i)] = thresholdCLSAGHash(
			"Aperod/CLSAG/v1/challenge", session.Message, session.RingKeys, session.RingCommitments, session.PseudoOut, ki, dBytes, i, l, r,
		)
	}
	return ki, dBytes, muP, muC, c[session.RealIdx], c[0], bindingFactors, nil
}

func thresholdFROSTBindingFactor(sessionID, message crypto.Hash32, signerIndex int, bindList []byte) *edwards25519.Scalar {
	h := sha512.New()
	h.Write([]byte("aperod/threshold-clsag/frost-bind/v1"))
	h.Write(sessionID[:])
	h.Write(message[:])
	var ib [4]byte
	binary.BigEndian.PutUint32(ib[:], uint32(signerIndex)) // #nosec G115 -- signerIndex validated in [1, total]
	h.Write(ib[:])
	h.Write(bindList)
	var wide [64]byte
	copy(wide[:], h.Sum(nil))
	s, _ := edwards25519.NewScalar().SetUniformBytes(wide[:])
	return s
}

func thresholdCLSAGHash(domain string, message crypto.Hash32, keys []crypto.Point32, commitments []crypto.Commitment, pseudo crypto.Commitment, image crypto.KeyImage, d crypto.Point32, index int, l, r *edwards25519.Point) *edwards25519.Scalar {
	h := sha512.New()
	h.Write([]byte(domain))
	h.Write(message[:])
	for i := 0; i < crypto.RingSize; i++ {
		h.Write(keys[i][:])
		h.Write(commitments[i][:])
	}
	h.Write(pseudo[:])
	h.Write(image[:])
	h.Write(d[:])
	if index >= 0 {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(index)) // #nosec G115 -- index >= 0 checked above
		h.Write(b[:])
		h.Write(l.Bytes())
		h.Write(r.Bytes())
	}
	var wide [64]byte
	copy(wide[:], h.Sum(nil))
	s, _ := edwards25519.NewScalar().SetUniformBytes(wide[:])
	return s
}

func proveThresholdKeyImageDLEQ(
	secret *edwards25519.Scalar,
	pub crypto.Point32,
	ringKey crypto.Point32,
	partialKI crypto.KeyImage,
	sessionID crypto.Hash32,
) (crypto.KeyImageDLEQProof, error) {
	k, err := randomEdScalar()
	if err != nil {
		return crypto.KeyImageDLEQProof{}, err
	}
	defer k.Set(edwards25519.NewScalar())
	hp := crypto.HashToCurvePoint(ringKey[:])
	a1 := (&edwards25519.Point{}).ScalarBaseMult(k)
	a2 := (&edwards25519.Point{}).ScalarMult(k, hp)
	c := thresholdDLEQChallenge(pub, ringKey, partialKI, sessionID, a1, a2)
	r := edwards25519.NewScalar().MultiplyAdd(c, secret, k)
	var proof crypto.KeyImageDLEQProof
	copy(proof.CommitmentG[:], a1.Bytes())
	copy(proof.CommitmentHp[:], a2.Bytes())
	copy(proof.Response[:], r.Bytes())
	return proof, nil
}

func verifyThresholdKeyImageDLEQ(
	pub crypto.Point32,
	ringKey crypto.Point32,
	partialKI crypto.KeyImage,
	sessionID crypto.Hash32,
	proof crypto.KeyImageDLEQProof,
) error {
	pubPt, err := crypto.PointFromBytes(pub[:])
	if err != nil {
		return err
	}
	kiPt, err := crypto.PointFromBytes(partialKI[:])
	if err != nil {
		return err
	}
	a1, err := crypto.PointFromBytes(proof.CommitmentG[:])
	if err != nil {
		return err
	}
	a2, err := crypto.PointFromBytes(proof.CommitmentHp[:])
	if err != nil {
		return err
	}
	r, err := crypto.ScalarFromBytes(proof.Response[:])
	if err != nil {
		return err
	}
	c := thresholdDLEQChallenge(pub, ringKey, partialKI, sessionID, a1, a2)
	hp := crypto.HashToCurvePoint(ringKey[:])
	lhs1 := (&edwards25519.Point{}).ScalarBaseMult(r)
	rhs1 := new(edwards25519.Point).Add(a1, (&edwards25519.Point{}).ScalarMult(c, pubPt))
	if lhs1.Equal(rhs1) != 1 {
		return fmt.Errorf("threshold DLEQ G verification failed")
	}
	lhs2 := (&edwards25519.Point{}).ScalarMult(r, hp)
	rhs2 := new(edwards25519.Point).Add(a2, (&edwards25519.Point{}).ScalarMult(c, kiPt))
	if lhs2.Equal(rhs2) != 1 {
		return fmt.Errorf("threshold DLEQ Hp verification failed")
	}
	return nil
}

func thresholdDLEQChallenge(pub, ringKey crypto.Point32, partialKI crypto.KeyImage, sessionID crypto.Hash32, a1, a2 *edwards25519.Point) *edwards25519.Scalar {
	h := sha512.New()
	h.Write([]byte("aperod/threshold-clsag/ki-dleq/v1"))
	h.Write(sessionID[:])
	h.Write(pub[:])
	h.Write(ringKey[:])
	h.Write(partialKI[:])
	h.Write(a1.Bytes())
	h.Write(a2.Bytes())
	var wide [64]byte
	copy(wide[:], h.Sum(nil))
	s, _ := edwards25519.NewScalar().SetUniformBytes(wide[:])
	return s
}

func validateThresholdSessionBasic(session ThresholdCLSAGSession, total int, requireMessage bool) error {
	if session.SessionID == (crypto.Hash32{}) {
		return fmt.Errorf("threshold CLSAG: nonzero session ID required")
	}
	if requireMessage && session.Message == (crypto.Hash32{}) {
		return fmt.Errorf("threshold CLSAG: nonzero signing message required")
	}
	if len(session.SignerIndices) < 2 || len(session.SignerIndices) > total {
		return fmt.Errorf("threshold CLSAG: invalid signer set size %d (total %d)", len(session.SignerIndices), total)
	}
	if len(session.RingKeys) != crypto.RingSize || len(session.RingCommitments) != crypto.RingSize ||
		session.RealIdx < 0 || session.RealIdx >= crypto.RingSize {
		return fmt.Errorf("threshold CLSAG: invalid ring dimensions")
	}
	sorted := append([]int(nil), session.SignerIndices...)
	sort.Ints(sorted)
	for i, idx := range sorted {
		if idx < 1 || idx > total {
			return fmt.Errorf("threshold CLSAG: signer index %d out of range [1,%d]", idx, total)
		}
		if i > 0 && sorted[i-1] == idx {
			return fmt.Errorf("threshold CLSAG: duplicate signer index %d", idx)
		}
	}
	return nil
}

func validateThresholdSessionForSigner(session ThresholdCLSAGSession, threshold, total, selfIdx int, requireMessage bool) error {
	if err := validateThresholdSessionBasic(session, total, requireMessage); err != nil {
		return err
	}
	if len(session.SignerIndices) != threshold {
		return fmt.Errorf("threshold CLSAG: need exactly %d signers, got %d", threshold, len(session.SignerIndices))
	}
	if !containsInt(session.SignerIndices, selfIdx) {
		return fmt.Errorf("threshold CLSAG: participant %d not in signer set", selfIdx)
	}
	return nil
}

func thresholdLagrangeCoeff(i int, set []int) (*edwards25519.Scalar, error) {
	num := scalarFromInt(1)
	den := scalarFromInt(1)
	xi := scalarFromInt(i)
	seen := make(map[int]struct{}, len(set))
	for _, j := range set {
		if _, dup := seen[j]; dup {
			return nil, fmt.Errorf("threshold CLSAG: duplicate index %d in Lagrange set", j)
		}
		seen[j] = struct{}{}
		if j == i {
			continue
		}
		xj := scalarFromInt(j)
		negXj := edwards25519.NewScalar().Negate(xj)
		num.Multiply(num, negXj)
		diff := edwards25519.NewScalar().Subtract(xi, xj)
		den.Multiply(den, diff)
	}
	if den.Equal(edwards25519.NewScalar()) == 1 {
		return nil, fmt.Errorf("threshold CLSAG: zero Lagrange denominator")
	}
	invDen := edwards25519.NewScalar().Invert(den)
	return edwards25519.NewScalar().Multiply(num, invDen), nil
}

func evalCommitmentPoly(commits []crypto.Point32, x int) (*edwards25519.Point, error) {
	acc := edwards25519.NewIdentityPoint()
	xScalar := scalarFromInt(x)
	xPow := scalarFromInt(1)
	for _, c := range commits {
		pt, err := crypto.PointFromBytes(c[:])
		if err != nil {
			return nil, err
		}
		acc.Add(acc, (&edwards25519.Point{}).ScalarMult(xPow, pt))
		xPow.Multiply(xPow, xScalar)
	}
	return acc, nil
}

func randomEdScalar() (*edwards25519.Scalar, error) {
	var buf [64]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, err
	}
	return edwards25519.NewScalar().SetUniformBytes(buf[:])
}

func scalarFromInt(n int) *edwards25519.Scalar {
	var buf [32]byte
	binary.LittleEndian.PutUint64(buf[:8], uint64(n)) // #nosec G115 -- n >= 1 (participant index or 1)
	s, _ := edwards25519.NewScalar().SetCanonicalBytes(buf[:])
	return s
}

func containsInt(slice []int, target int) bool {
	for _, v := range slice {
		if v == target {
			return true
		}
	}
	return false
}

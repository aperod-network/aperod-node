package consensus

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"sync"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

// PreparedVote is a validator's signed prepare vote for one candidate block at
// (Genesis, Height, Epoch, Round). A quorum of PreparedVotes forms a
// PreparedCertificate that locks the block across subsequent round changes.
type PreparedVote struct {
	Genesis      crypto.Hash32          `json:"genesis"`
	Height       uint64                 `json:"height"`
	Epoch        uint64                 `json:"epoch"`
	Round        uint32                 `json:"round"`
	BlockHash    crypto.Hash32          `json:"block_hash"`
	ValidatorPub crypto.ValidatorPubKey `json:"validator_pub"`
	Signature    []byte                 `json:"signature"`
}

// PreparedVoteSignMsg returns the domain-separated signing digest for a prepare vote.
func PreparedVoteSignMsg(genesis crypto.Hash32, height, epoch uint64, round uint32, blockHash crypto.Hash32) crypto.Hash32 {
	var hBytes, eBytes [8]byte
	var rBytes [4]byte
	binary.BigEndian.PutUint64(hBytes[:], height)
	binary.BigEndian.PutUint64(eBytes[:], epoch)
	binary.BigEndian.PutUint32(rBytes[:], round)
	return crypto.HashBytes(
		[]byte("aperod/view-change/prepare/v1"),
		genesis[:], hBytes[:], eBytes[:], rBytes[:], blockHash[:],
	)
}

// PreparedCertificate aggregates a BFT quorum (2f+1) of distinct PreparedVotes
// for one block at (Genesis, Height, Epoch, Round).
type PreparedCertificate struct {
	Genesis   crypto.Hash32  `json:"genesis"`
	Height    uint64         `json:"height"`
	Epoch     uint64         `json:"epoch"`
	Round     uint32         `json:"round"`
	BlockHash crypto.Hash32  `json:"block_hash"`
	Votes     []PreparedVote `json:"votes"`
}

// BFTQuorum returns the minimum quorum size (2f+1 = floor(2n/3)+1) required
// for quorum intersection in an n-validator committee.
func BFTQuorum(committeeSize int) int {
	if committeeSize <= 0 {
		return 1
	}
	return (2*committeeSize)/3 + 1
}

// Digest returns a canonical hash committing to the certificate's block, round,
// and sorted validator identities.
func (pc *PreparedCertificate) Digest() crypto.Hash32 {
	if pc == nil {
		return crypto.Hash32{}
	}
	var hBytes, eBytes [8]byte
	var rBytes [4]byte
	binary.BigEndian.PutUint64(hBytes[:], pc.Height)
	binary.BigEndian.PutUint64(eBytes[:], pc.Epoch)
	binary.BigEndian.PutUint32(rBytes[:], pc.Round)
	parts := [][]byte{
		[]byte("aperod/view-change/prepared-cert/v1"),
		pc.Genesis[:], hBytes[:], eBytes[:], rBytes[:], pc.BlockHash[:],
	}
	for _, v := range pc.Votes {
		parts = append(parts, v.ValidatorPub, v.Signature)
	}
	return crypto.HashBytes(parts...)
}

// Verify checks that pc holds a valid quorum of distinct, canonically ordered
// committee signatures for (genesis, height, epoch).
func (pc *PreparedCertificate) Verify(
	genesis crypto.Hash32,
	height, epoch uint64,
	committee []crypto.ValidatorPubKey,
	authorityFork *core.ValidatorAuthorityFork,
) error {
	if pc == nil {
		return fmt.Errorf("prepared certificate: nil")
	}
	if genesis == (crypto.Hash32{}) || pc.Genesis != genesis ||
		pc.Height != height || pc.Epoch != epoch || pc.BlockHash == (crypto.Hash32{}) {
		return fmt.Errorf("prepared certificate: mismatched chain, height, epoch, or empty block hash")
	}
	if len(committee) == 0 {
		return fmt.Errorf("prepared certificate: empty committee")
	}
	members := make(map[string]struct{}, len(committee))
	for _, pub := range committee {
		members[pub.Hex()] = struct{}{}
	}
	quorum := BFTQuorum(len(committee))
	if len(pc.Votes) < quorum {
		return fmt.Errorf("prepared certificate: %d votes < quorum %d", len(pc.Votes), quorum)
	}
	msg := PreparedVoteSignMsg(pc.Genesis, pc.Height, pc.Epoch, pc.Round, pc.BlockHash)
	seen := make(map[string]struct{}, len(pc.Votes))
	for i, vote := range pc.Votes {
		if vote.Genesis != pc.Genesis || vote.Height != pc.Height ||
			vote.Epoch != pc.Epoch || vote.Round != pc.Round || vote.BlockHash != pc.BlockHash {
			return fmt.Errorf("prepared certificate: vote %d metadata mismatch", i)
		}
		if err := crypto.ValidateValidatorPublicKey(vote.ValidatorPub); err != nil {
			return fmt.Errorf("prepared certificate: vote %d invalid pubkey", i)
		}
		hexKey := vote.ValidatorPub.Hex()
		if _, ok := members[hexKey]; !ok {
			return fmt.Errorf("prepared certificate: vote %d signer not in committee", i)
		}
		if _, dup := seen[hexKey]; dup {
			return fmt.Errorf("prepared certificate: duplicate vote from %s", vote.ValidatorPub.ID())
		}
		if i > 0 && bytes.Compare(pc.Votes[i-1].ValidatorPub, vote.ValidatorPub) >= 0 {
			return fmt.Errorf("prepared certificate: votes must be strictly sorted by validator pubkey")
		}
		seen[hexKey] = struct{}{}
		auth := authorityFork.Authority(vote.ValidatorPub, height)
		if len(vote.Signature) != 64 || !auth.Verify(msg, vote.Signature) {
			return fmt.Errorf("prepared certificate: invalid signature from %s", vote.ValidatorPub.ID())
		}
	}
	return nil
}

// RoundChangeMessage is a validator's signed timeout/view-change message
// advancing from FromRound to TargetRound at (Genesis, Height, Epoch). If the
// validator observed a PreparedCertificate at an earlier round, it MUST attach
// the highest-round PreparedCertificate so the next proposer preserves safety.
type RoundChangeMessage struct {
	Genesis      crypto.Hash32          `json:"genesis"`
	Height       uint64                 `json:"height"`
	Epoch        uint64                 `json:"epoch"`
	FromRound    uint32                 `json:"from_round"`
	TargetRound  uint32                 `json:"target_round"`
	ValidatorPub crypto.ValidatorPubKey `json:"validator_pub"`
	Prepared     *PreparedCertificate   `json:"prepared,omitempty"`
	Signature    []byte                 `json:"signature"`
}

// RoundChangeSignMsg returns the domain-separated signing digest for a round-change message.
func RoundChangeSignMsg(msg RoundChangeMessage) crypto.Hash32 {
	var hBytes, eBytes [8]byte
	var fromBytes, targetBytes [4]byte
	binary.BigEndian.PutUint64(hBytes[:], msg.Height)
	binary.BigEndian.PutUint64(eBytes[:], msg.Epoch)
	binary.BigEndian.PutUint32(fromBytes[:], msg.FromRound)
	binary.BigEndian.PutUint32(targetBytes[:], msg.TargetRound)
	prepDigest := msg.Prepared.Digest()
	return crypto.HashBytes(
		[]byte("aperod/view-change/round-change/v1"),
		msg.Genesis[:], hBytes[:], eBytes[:], fromBytes[:], targetBytes[:], prepDigest[:],
	)
}

// RoundChangeCertificate aggregates a BFT quorum (2f+1) of distinct
// RoundChangeMessages authorizing a view change to TargetRound.
type RoundChangeCertificate struct {
	Genesis     crypto.Hash32        `json:"genesis"`
	Height      uint64               `json:"height"`
	Epoch       uint64               `json:"epoch"`
	TargetRound uint32               `json:"target_round"`
	Messages    []RoundChangeMessage `json:"messages"`
}

// Verify validates the certificate's quorum, signatures, and embedded prepared
// certificates. If any message carries a valid PreparedCertificate, Verify
// returns the highest-round prepared block hash (lockedValue, hasLock=true).
// Conflicting prepared certificates at the same highest round fail closed.
func (rc *RoundChangeCertificate) Verify(
	genesis crypto.Hash32,
	height, epoch uint64,
	committee []crypto.ValidatorPubKey,
	authorityFork *core.ValidatorAuthorityFork,
) (lockedValue crypto.Hash32, hasLock bool, err error) {
	if rc == nil {
		return crypto.Hash32{}, false, fmt.Errorf("round-change certificate: nil")
	}
	if genesis == (crypto.Hash32{}) || rc.Genesis != genesis ||
		rc.Height != height || rc.Epoch != epoch || rc.TargetRound == 0 {
		return crypto.Hash32{}, false, fmt.Errorf("round-change certificate: invalid chain, height, epoch, or target round")
	}
	if len(committee) == 0 {
		return crypto.Hash32{}, false, fmt.Errorf("round-change certificate: empty committee")
	}
	members := make(map[string]struct{}, len(committee))
	for _, pub := range committee {
		members[pub.Hex()] = struct{}{}
	}
	quorum := BFTQuorum(len(committee))
	if len(rc.Messages) < quorum {
		return crypto.Hash32{}, false, fmt.Errorf("round-change certificate: %d messages < quorum %d", len(rc.Messages), quorum)
	}
	seen := make(map[string]struct{}, len(rc.Messages))
	var highestRound uint32
	for i, msg := range rc.Messages {
		if msg.Genesis != rc.Genesis || msg.Height != rc.Height ||
			msg.Epoch != rc.Epoch || msg.TargetRound != rc.TargetRound ||
			msg.FromRound >= msg.TargetRound {
			return crypto.Hash32{}, false, fmt.Errorf("round-change certificate: message %d metadata mismatch", i)
		}
		if err := crypto.ValidateValidatorPublicKey(msg.ValidatorPub); err != nil {
			return crypto.Hash32{}, false, fmt.Errorf("round-change certificate: message %d invalid pubkey", i)
		}
		hexKey := msg.ValidatorPub.Hex()
		if _, ok := members[hexKey]; !ok {
			return crypto.Hash32{}, false, fmt.Errorf("round-change certificate: message %d signer not in committee", i)
		}
		if _, dup := seen[hexKey]; dup {
			return crypto.Hash32{}, false, fmt.Errorf("round-change certificate: duplicate message from %s", msg.ValidatorPub.ID())
		}
		if i > 0 && bytes.Compare(rc.Messages[i-1].ValidatorPub, msg.ValidatorPub) >= 0 {
			return crypto.Hash32{}, false, fmt.Errorf("round-change certificate: messages must be strictly sorted")
		}
		seen[hexKey] = struct{}{}
		auth := authorityFork.Authority(msg.ValidatorPub, height)
		digest := RoundChangeSignMsg(msg)
		if len(msg.Signature) != 64 || !auth.Verify(digest, msg.Signature) {
			return crypto.Hash32{}, false, fmt.Errorf("round-change certificate: invalid signature from %s", msg.ValidatorPub.ID())
		}
		if msg.Prepared != nil {
			if msg.Prepared.Round >= rc.TargetRound {
				return crypto.Hash32{}, false, fmt.Errorf("round-change certificate: prepared round %d >= target round %d",
					msg.Prepared.Round, rc.TargetRound)
			}
			if err := msg.Prepared.Verify(genesis, height, epoch, committee, authorityFork); err != nil {
				return crypto.Hash32{}, false, fmt.Errorf("round-change certificate: invalid embedded prepared cert: %w", err)
			}
			if !hasLock || msg.Prepared.Round > highestRound {
				highestRound = msg.Prepared.Round
				lockedValue = msg.Prepared.BlockHash
				hasLock = true
			} else if msg.Prepared.Round == highestRound && msg.Prepared.BlockHash != lockedValue {
				return crypto.Hash32{}, false, fmt.Errorf("round-change certificate: conflicting prepared certificates at round %d", highestRound)
			}
		}
	}
	return lockedValue, hasLock, nil
}

// ValidateRoundChangeProposal enforces the BFT view-change safety invariant:
//   - when viewChangeActivation == 0 or height < viewChangeActivation, view-change
//     certificates are disabled and rejected (preserving historical rules)
//   - the proposer must match the scheduled proposer for cert.TargetRound
//   - if the certificate carries a highest prepared value, proposedBlockHash
//     MUST equal that locked value (the next proposer cannot substitute another block).
func ValidateRoundChangeProposal(
	genesis crypto.Hash32,
	height, epoch, viewChangeActivation uint64,
	committee []crypto.ValidatorPubKey,
	authorityFork *core.ValidatorAuthorityFork,
	cert *RoundChangeCertificate,
	proposer crypto.ValidatorPubKey,
	proposedBlockHash crypto.Hash32,
) error {
	if viewChangeActivation == 0 || height < viewChangeActivation {
		return fmt.Errorf("view-change: not active at height %d", height)
	}
	if cert == nil {
		return fmt.Errorf("view-change: round-change certificate required")
	}
	if len(committee) == 0 {
		return fmt.Errorf("view-change: empty committee")
	}
	expectedProposer := committee[int(cert.TargetRound)%len(committee)]
	if !expectedProposer.Equals(proposer) {
		return fmt.Errorf("view-change: proposer %s is not scheduled for round %d (want %s)",
			proposer.ID(), cert.TargetRound, expectedProposer.ID())
	}
	lockedValue, hasLock, err := cert.Verify(genesis, height, epoch, committee, authorityFork)
	if err != nil {
		return err
	}
	if hasLock && proposedBlockHash != lockedValue {
		return fmt.Errorf("view-change safety violation: round %d proposer attempted to replace locked value %x with %x",
			cert.TargetRound, lockedValue[:6], proposedBlockHash[:6])
	}
	return nil
}

// RoundChangeTrackerSnapshot is the durable, restart-safe state of one
// validator's view-change tracker (preserving its highest prepared lock across
// crashes between prepare and commit).
type RoundChangeTrackerSnapshot struct {
	Genesis         crypto.Hash32        `json:"genesis"`
	Height          uint64               `json:"height"`
	Epoch           uint64               `json:"epoch"`
	CurrentRound    uint32               `json:"current_round"`
	HighestPrepared *PreparedCertificate `json:"highest_prepared,omitempty"`
}

// RoundChangeTracker collects prepare votes and round-change messages for one
// height and maintains the local node's safety lock across restarts.
type RoundChangeTracker struct {
	mu              sync.Mutex
	genesis         crypto.Hash32
	height          uint64
	epoch           uint64
	currentRound    uint32
	committee       []crypto.ValidatorPubKey
	authorityFork   *core.ValidatorAuthorityFork
	highestPrepared *PreparedCertificate
	prepareVotes    map[uint32]map[crypto.Hash32]map[string]PreparedVote
	roundChanges    map[uint32]map[string]RoundChangeMessage
}

// NewRoundChangeTracker constructs a tracker for one (genesis, height, epoch, committee).
func NewRoundChangeTracker(
	genesis crypto.Hash32,
	height, epoch uint64,
	initialRound uint32,
	committee []crypto.ValidatorPubKey,
	authorityFork *core.ValidatorAuthorityFork,
) *RoundChangeTracker {
	copied := make([]crypto.ValidatorPubKey, len(committee))
	for i, pub := range committee {
		copied[i] = append(crypto.ValidatorPubKey(nil), pub...)
	}
	return &RoundChangeTracker{
		genesis:       genesis,
		height:        height,
		epoch:         epoch,
		currentRound:  initialRound,
		committee:     copied,
		authorityFork: authorityFork,
		prepareVotes:  make(map[uint32]map[crypto.Hash32]map[string]PreparedVote),
		roundChanges:  make(map[uint32]map[string]RoundChangeMessage),
	}
}

// TakeSnapshot returns a deep copy of the durable lock state for persistence.
func (t *RoundChangeTracker) TakeSnapshot() RoundChangeTrackerSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	snap := RoundChangeTrackerSnapshot{
		Genesis:      t.genesis,
		Height:       t.height,
		Epoch:        t.epoch,
		CurrentRound: t.currentRound,
	}
	if t.highestPrepared != nil {
		cp := *t.highestPrepared
		cp.Votes = append([]PreparedVote(nil), t.highestPrepared.Votes...)
		snap.HighestPrepared = &cp
	}
	return snap
}

// RestoreFromSnapshot restores durable lock state after a node restart.
func (t *RoundChangeTracker) RestoreFromSnapshot(snap RoundChangeTrackerSnapshot) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if snap.Genesis != t.genesis || snap.Height != t.height || snap.Epoch != t.epoch {
		return fmt.Errorf("round-change restore: snapshot metadata mismatch")
	}
	if snap.HighestPrepared != nil {
		if err := snap.HighestPrepared.Verify(t.genesis, t.height, t.epoch, t.committee, t.authorityFork); err != nil {
			return fmt.Errorf("round-change restore: invalid persisted prepared cert: %w", err)
		}
		cp := *snap.HighestPrepared
		cp.Votes = append([]PreparedVote(nil), snap.HighestPrepared.Votes...)
		t.highestPrepared = &cp
	}
	if snap.CurrentRound > t.currentRound {
		t.currentRound = snap.CurrentRound
	}
	return nil
}

// AddPrepareVote validates and records a prepare vote. When a quorum is reached
// for (round, blockHash), it forms and locks the PreparedCertificate and returns it.
func (t *RoundChangeTracker) AddPrepareVote(vote PreparedVote) (*PreparedCertificate, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if vote.Genesis != t.genesis || vote.Height != t.height || vote.Epoch != t.epoch || vote.BlockHash == (crypto.Hash32{}) {
		return nil, fmt.Errorf("prepare vote: mismatched chain, height, epoch, or empty block hash")
	}
	if !t.inCommitteeLocked(vote.ValidatorPub) {
		return nil, fmt.Errorf("prepare vote: signer not in committee")
	}
	msg := PreparedVoteSignMsg(vote.Genesis, vote.Height, vote.Epoch, vote.Round, vote.BlockHash)
	auth := t.authorityFork.Authority(vote.ValidatorPub, t.height)
	if len(vote.Signature) != 64 || !auth.Verify(msg, vote.Signature) {
		return nil, fmt.Errorf("prepare vote: invalid signature")
	}
	if t.prepareVotes[vote.Round] == nil {
		t.prepareVotes[vote.Round] = make(map[crypto.Hash32]map[string]PreparedVote)
	}
	if t.prepareVotes[vote.Round][vote.BlockHash] == nil {
		t.prepareVotes[vote.Round][vote.BlockHash] = make(map[string]PreparedVote)
	}
	hexKey := vote.ValidatorPub.Hex()
	if _, exists := t.prepareVotes[vote.Round][vote.BlockHash][hexKey]; exists {
		return nil, nil // idempotent duplicate
	}
	t.prepareVotes[vote.Round][vote.BlockHash][hexKey] = vote
	if len(t.prepareVotes[vote.Round][vote.BlockHash]) < BFTQuorum(len(t.committee)) {
		return nil, nil
	}
	votes := make([]PreparedVote, 0, len(t.prepareVotes[vote.Round][vote.BlockHash]))
	for _, v := range t.prepareVotes[vote.Round][vote.BlockHash] {
		votes = append(votes, v)
	}
	sort.Slice(votes, func(i, j int) bool {
		return bytes.Compare(votes[i].ValidatorPub, votes[j].ValidatorPub) < 0
	})
	cert := &PreparedCertificate{
		Genesis:   t.genesis,
		Height:    t.height,
		Epoch:     t.epoch,
		Round:     vote.Round,
		BlockHash: vote.BlockHash,
		Votes:     votes,
	}
	if t.highestPrepared == nil || cert.Round > t.highestPrepared.Round {
		t.highestPrepared = cert
	}
	return cert, nil
}

// BuildRoundChangeMessage signs a timeout message advancing to targetRound,
// automatically attaching the local highest prepared certificate if any.
func (t *RoundChangeTracker) BuildRoundChangeMessage(priv crypto.ValidatorPrivKey, targetRound uint32) (RoundChangeMessage, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if targetRound <= t.currentRound {
		return RoundChangeMessage{}, fmt.Errorf("round-change: target round %d must exceed current round %d", targetRound, t.currentRound)
	}
	msg := RoundChangeMessage{
		Genesis:      t.genesis,
		Height:       t.height,
		Epoch:        t.epoch,
		FromRound:    t.currentRound,
		TargetRound:  targetRound,
		ValidatorPub: priv.Public(),
	}
	if t.highestPrepared != nil && t.highestPrepared.Round < targetRound {
		cp := *t.highestPrepared
		cp.Votes = append([]PreparedVote(nil), t.highestPrepared.Votes...)
		msg.Prepared = &cp
	}
	sig, err := priv.Sign(RoundChangeSignMsg(msg))
	if err != nil {
		return RoundChangeMessage{}, err
	}
	msg.Signature = sig
	return msg, nil
}

// AddRoundChangeMessage validates and records a round-change message. Once a
// quorum is collected for msg.TargetRound, it returns the verified
// RoundChangeCertificate and advances CurrentRound.
func (t *RoundChangeTracker) AddRoundChangeMessage(msg RoundChangeMessage) (*RoundChangeCertificate, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if msg.Genesis != t.genesis || msg.Height != t.height || msg.Epoch != t.epoch ||
		msg.TargetRound == 0 || msg.FromRound >= msg.TargetRound {
		return nil, fmt.Errorf("round-change message: metadata mismatch")
	}
	if !t.inCommitteeLocked(msg.ValidatorPub) {
		return nil, fmt.Errorf("round-change message: signer not in committee")
	}
	auth := t.authorityFork.Authority(msg.ValidatorPub, t.height)
	if len(msg.Signature) != 64 || !auth.Verify(RoundChangeSignMsg(msg), msg.Signature) {
		return nil, fmt.Errorf("round-change message: invalid signature")
	}
	if msg.Prepared != nil {
		if msg.Prepared.Round >= msg.TargetRound {
			return nil, fmt.Errorf("round-change message: prepared round >= target round")
		}
		if err := msg.Prepared.Verify(t.genesis, t.height, t.epoch, t.committee, t.authorityFork); err != nil {
			return nil, fmt.Errorf("round-change message: invalid prepared cert: %w", err)
		}
		if t.highestPrepared == nil || msg.Prepared.Round > t.highestPrepared.Round {
			cp := *msg.Prepared
			cp.Votes = append([]PreparedVote(nil), msg.Prepared.Votes...)
			t.highestPrepared = &cp
		}
	}
	if t.roundChanges[msg.TargetRound] == nil {
		t.roundChanges[msg.TargetRound] = make(map[string]RoundChangeMessage)
	}
	hexKey := msg.ValidatorPub.Hex()
	if _, exists := t.roundChanges[msg.TargetRound][hexKey]; exists {
		return nil, nil // idempotent duplicate
	}
	t.roundChanges[msg.TargetRound][hexKey] = msg
	if len(t.roundChanges[msg.TargetRound]) < BFTQuorum(len(t.committee)) {
		return nil, nil
	}
	msgs := make([]RoundChangeMessage, 0, len(t.roundChanges[msg.TargetRound]))
	for _, m := range t.roundChanges[msg.TargetRound] {
		msgs = append(msgs, m)
	}
	sort.Slice(msgs, func(i, j int) bool {
		return bytes.Compare(msgs[i].ValidatorPub, msgs[j].ValidatorPub) < 0
	})
	cert := &RoundChangeCertificate{
		Genesis:     t.genesis,
		Height:      t.height,
		Epoch:       t.epoch,
		TargetRound: msg.TargetRound,
		Messages:    msgs,
	}
	if _, _, err := cert.Verify(t.genesis, t.height, t.epoch, t.committee, t.authorityFork); err != nil {
		return nil, err
	}
	if msg.TargetRound > t.currentRound {
		t.currentRound = msg.TargetRound
	}
	return cert, nil
}

func (t *RoundChangeTracker) inCommitteeLocked(pub crypto.ValidatorPubKey) bool {
	for _, member := range t.committee {
		if member.Equals(pub) {
			return true
		}
	}
	return false
}

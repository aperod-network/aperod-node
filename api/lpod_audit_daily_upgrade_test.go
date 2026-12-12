package api

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/lpod"
	"github.com/aperod/aperod/store"
)

func TestVerifyDailyLPoDAudit_DailyUpgradeActivationAndPendingAccrual(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = db.Close() }()

	pubRaw, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("validator key: %v", err)
	}
	valPub := crypto.ValidatorPubKey(pubRaw)
	leaderKeys, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatalf("leader keys: %v", err)
	}
	leaderAddr := crypto.AddressFromKeys(crypto.MainnetByte, leaderKeys)
	guardianKeys, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatalf("guardian keys: %v", err)
	}
	guardianAddr := crypto.AddressFromKeys(crypto.MainnetByte, guardianKeys)

	vaultID := valPub.Hex()
	var vaultBytes [32]byte
	copy(vaultBytes[:], valPub)
	posID := crypto.HashBytes([]byte("daily-upgrade-pos-1"))
	posIDHex := hex.EncodeToString(posID[:])

	alloc := &store.LPoDAllocation{
		Version:                   1,
		PositionLifecycleVersion:  1,
		FundingHeight:             1,
		FundingBlock:              crypto.HashBytes([]byte("funding")),
		Genesis:                   crypto.HashBytes([]byte("genesis")),
		ReconciliationRoot:        crypto.HashBytes([]byte("root")),
		InitialValidatorRemaining: 2_000_000_000 * lpod.Unit,
		ValidatorRemaining:        2_000_000_000 * lpod.Unit,
		Remaining:                 7_000_000_000*lpod.Unit - lpod.InitialNAPRO,
	}
	deposit := core.LPoDPositionAction{
		Action:      core.LPoDDeposit,
		PositionID:  posID,
		Vault:       vaultBytes,
		Beneficiary: guardianAddr,
		Amount:      500_000 * lpod.Unit,
	}

	// Block 10 (parent before activation): non-zero Due and APRCarry.
	parentTS := int64(1_796_904_362_000_000_000)
	parentBlock := &core.Block{
		Header: core.BlockHeader{
			Height:       10,
			PrevHash:     crypto.HashBytes([]byte("b9")),
			Timestamp:    parentTS,
			ValidatorPub: valPub,
		},
	}
	parentBlock.Header.MerkleRoot = core.MerkleRoot(parentBlock.Txs)
	if err := db.PutBlock(parentBlock.Hash(), &store.StoredBlock{
		Height: 10, Hash: parentBlock.Hash(), PrevHash: parentBlock.Header.PrevHash, Timestamp: parentTS,
	}); err != nil {
		t.Fatalf("put parent block: %v", err)
	}

	before := &store.LPoDCheckpoint{
		Allocation: alloc,
		Carries:    map[string]lpod.Carry{},
		State: lpod.State{
			FundingDebit:      lpod.InitialNAPRO,
			Balance:           lpod.InitialNAPRO,
			RewardInflow:      400,
			AccruedLiability:  1000,
			AngelPaid:         400,
			UnfundedLiability: 600,
			LastHeight:        10,
		},
		Positions: map[string]store.LPoDPosition{
			posIDHex: {
				Deposit:  deposit,
				Due:      600,
				APRCarry: 123456789,
			},
		},
	}

	// Block 11: future-only daily upgrade activation (ValidatorDailyPayoutVersion 0 -> 1).
	actTS := parentTS + 3_000_000_000
	nextBoundary := actTS + 30*3600*1_000_000_000
	afterAct := &store.LPoDCheckpoint{
		DailyPayoutVersion:          1,
		ValidatorDailyPayoutVersion: 1,
		NextValidatorPayoutNS:       nextBoundary,
		Allocation:                  alloc,
		Carries:                     map[string]lpod.Carry{},
		State: lpod.State{
			FundingDebit:     lpod.InitialNAPRO,
			Balance:          lpod.InitialNAPRO,
			RewardInflow:     500,
			AccruedLiability: 400, // reset to AngelPaid on futureOnlyActivation
			AngelPaid:        400,
			PendingLeader:    100,
			LastHeight:       11,
		},
		PendingValidatorPayouts: []store.LPoDDeferredValidatorPayout{
			{Validator: vaultID, Address: leaderAddr, AmountNAPRO: 100},
		},
		Positions: map[string]store.LPoDPosition{
			posIDHex: {
				Deposit:      deposit,
				Due:          0,
				PendingDue:   0,
				APRCarry:     0,
				NextPayoutNS: nextBoundary,
			},
		},
	}

	payoutTx := core.Transaction{Version: core.TxVersionLPoDPayout}
	payoutTx.Extra, _ = json.Marshal(core.LPoDPayoutAuthorization{Leader: leaderAddr, Digest: afterAct.Digest()})
	ckptTx := core.LPoDCheckpointTx(afterAct.Digest())

	actBlock := &core.Block{
		Header: core.BlockHeader{
			Height:       11,
			PrevHash:     parentBlock.Hash(),
			Timestamp:    actTS,
			ValidatorPub: valPub,
		},
		Txs: []core.Transaction{payoutTx, ckptTx},
	}
	actBlock.Header.MerkleRoot = core.MerkleRoot(actBlock.Txs)
	if err := db.PutBlock(actBlock.Hash(), &store.StoredBlock{
		Height: 11, Hash: actBlock.Hash(), PrevHash: actBlock.Header.PrevHash, Timestamp: actTS,
	}); err != nil {
		t.Fatalf("put act block: %v", err)
	}

	zero := uint64(0)
	tier, err := lpod.TierFor(100_000*lpod.Unit + 500_000*lpod.Unit)
	if err != nil {
		t.Fatalf("tier: %v", err)
	}
	actRecord := &store.LPoDBlockAudit{
		Height:                     11,
		BlockHash:                  actBlock.Hash(),
		ParentHash:                 parentBlock.Hash(),
		HeaderTimestamp:            actTS,
		BeforeCheckpointDigest:     before.Digest(),
		AfterCheckpointDigest:      afterAct.Digest(),
		PayoutTransactionHash:      payoutTx.Hash(),
		ProtocolBaseFeeBurnNAPRO:   &zero,
		SignedIntentionalBurnNAPRO: &zero,
		AVMGasBurnNAPRO:            &zero,
		TotalBurnNAPRO:             &zero,
		Vaults: []store.LPoDAuditVault{{
			ID:             vaultID,
			ValidatorStake: 100_000 * lpod.Unit,
			GuardianStake:  500_000 * lpod.Unit,
			TotalStake:     600_000 * lpod.Unit,
			TierStake:      600_000 * lpod.Unit,
			APRPercent:     tier.APRPercent,
			LeaderPercent:  tier.LeaderPercent,
		}},
		Positions: []store.LPoDAuditPosition{{
			ID:                  posIDHex,
			Beneficiary:         string(guardianAddr),
			SignedVault:         vaultID,
			EffectiveVault:      vaultID,
			EffectiveVaultAfter: vaultID,
			DueBefore:           0,
			Accrued:             0,
			Paid:                0,
			DueAfter:            0,
			APRCarryBefore:      0,
			APRCarryAfter:       0,
		}},
	}

	srv := &Server{blockStore: db}
	projectedStake := map[string]store.LPoDValidatorStake{
		vaultID: {Amount: 100_000 * lpod.Unit, Active: true},
	}
	ckptCache := map[crypto.Hash32]*store.LPoDCheckpoint{
		parentBlock.Hash(): before,
		actBlock.Hash():    afterAct,
	}
	if err := srv.verifyDailyLPoDAuditWithCache(actBlock, actRecord, ckptCache, parentBlock, projectedStake); err != nil {
		t.Fatalf("activation block audit should pass: %v", err)
	}
}

package store

import (
	"encoding/json"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func TestCommitRawBlockPersistsCollateralMigrationKeyImage(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	_, validator, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	image, proof, err := crypto.ProveKeyImage(keys.Spend.Private, keys.Spend.Public, []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	extra, err := core.EncodeStakeCollateralMigrationExtraV2(core.StakeCollateralMigrationAuthorizationV2{
		Genesis: crypto.HashStr("genesis"), PubKey: validator, Generation: 1, Nonce: 1, ExpiryHeight: 50,
		Lots: []core.StakeCollateralMigrationLotV1{{TxHash: crypto.HashStr("lot"), Amount: 1,
			RecoveryOneTimePub: keys.View.Public, OwnerKeyImage: image, OwnerProof: proof}},
	})
	if err != nil {
		t.Fatal(err)
	}
	block := core.Block{Header: core.BlockHeader{Height: 1},
		Txs: []core.Transaction{{Version: core.TxVersionStake, Extra: extra}}}
	data, err := json.Marshal(block)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CommitRawBlockWithAVM(block.Hash(), 1, data, nil, crypto.Hash32{}); err != nil {
		t.Fatal(err)
	}
	if spent, err := db.IsKeyImageSpent(image); err != nil || !spent {
		t.Fatalf("spent=%v err=%v", spent, err)
	}
}

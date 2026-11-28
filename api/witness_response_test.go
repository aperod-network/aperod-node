package api

import (
	"encoding/hex"
	"testing"

	"github.com/aperod/aperod/core"
)

func TestWitnessBlockResponsePreservesVersionAndRoot(t *testing.T) {
	b := &core.Block{Header: core.BlockHeader{
		Height: 100, Version: core.WitnessHeaderVersion,
		WitnessRoot: core.WitnessRootV1(nil), BaseFee: core.InitialBaseFeePerByte,
	}}
	response, err := blockToResponse(b, 0)
	if err != nil {
		t.Fatal(err)
	}
	if response.HeaderVersion != b.Header.Version || response.WitnessRoot != hex.EncodeToString(b.Header.WitnessRoot[:]) {
		t.Fatal("API response lost witness commitment")
	}
	b.Header.Version = 0
	b.Header.WitnessRoot = [32]byte{}
	response, err = blockToResponse(b, 0)
	if err != nil {
		t.Fatal(err)
	}
	if response.HeaderVersion != 0 || response.WitnessRoot != "" {
		t.Fatal("legacy API response fabricated a witness commitment")
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) web3 Aperod APRO team

package api

// OverrideLPoDDailyMaxBlocksForTest swaps lpodDailyMaxBlocks for the duration
// of a unit test and returns a restore function.
func OverrideLPoDDailyMaxBlocksForTest(limit uint64) func() {
	prev := lpodDailyMaxBlocks
	lpodDailyMaxBlocks = limit
	return func() { lpodDailyMaxBlocks = prev }
}

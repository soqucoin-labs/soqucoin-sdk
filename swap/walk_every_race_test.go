// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

//go:build race

package swap

// walkEvery is the step of the walk through its cells. Under the race detector
// it is every eleventh: a cell runs on one goroutine and shares nothing with
// another, and the detector makes each several times slower.
const walkEvery = 11

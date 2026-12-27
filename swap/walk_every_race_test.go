// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

//go:build race

package swap

// walkEvery is the step of the walk through its cells. Under the race detector
// it is every thirty-third: a cell runs on one goroutine and shares nothing
// with another, the detector makes each several times slower, and go test
// stops a package's tests at ten minutes unless it is given another limit.
const walkEvery = 33

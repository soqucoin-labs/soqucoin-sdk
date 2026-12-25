// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package lockpair_test

import (
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// An amount at each of a party's two value lines plans the heights of its
// tier, and one shor above a line plans the next tier's: the depth Plan takes
// is the one htlc.MinDepth resolves, and Plan has no line of its own.
// Soqucoin then Litecoin at the floors: 126 and 873 blocks ahead at 30
// confirmations, 194 and 1,345 at 120, 320 and 2,222 at 288.
func TestPlanFollowsTheDepthOfTheAmount(t *testing.T) {
	const line30, line120 = 100 * types.ShorsPerSOQ, 10_000 * types.ShorsPerSOQ
	read := time.Now()
	for _, c := range []struct {
		amount         int64
		aheadR, aheadI int64
	}{
		{line30 - 1, 126, 873},
		{line30, 126, 873},
		{line30 + 1, 194, 1_345},
		{line120 - 1, 194, 1_345},
		{line120, 194, 1_345},
		{line120 + 1, 320, 2_222},
	} {
		i := lockpair.Lock{Chain: lockpair.Soqucoin, Tip: 131_000, ReadAt: read, Depth: htlc.MinDepth(c.amount, line30, line120)}
		r := lockpair.Lock{Chain: lockpair.Litecoin, Tip: 3_000_000, ReadAt: read}
		hi, hr, err := lockpair.Plan(i, r, read)
		if err != nil {
			t.Fatalf("%d shors: %v", c.amount, err)
		}
		if hr-r.Tip != c.aheadR || hi-i.Tip != c.aheadI {
			t.Errorf("%d shors: %d and %d blocks ahead, want %d and %d", c.amount, hr-r.Tip, hi-i.Tip, c.aheadR, c.aheadI)
		}
	}
}

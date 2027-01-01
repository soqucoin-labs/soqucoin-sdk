// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
)

var (
	// ErrOtherChain is a leg's refusal of a tip or a contract that is not of
	// the leg's own chain and network, and of a node that is of another.
	ErrOtherChain = errors.New("swap: the leg is of another chain or network")
	// ErrFundingWaits is the refusal of Leg.Fund while its node, or the wallet
	// of its node, holds in no block yet a transaction that pays the lock's
	// script, or a mempool whose entries the leg has not all read for one.
	// That last refusal is otherchain.ErrMempoolUnread too: a call reads so
	// many entries and keeps them, and the next call reads on.
	ErrFundingWaits = errors.New("swap: a transaction that pays the lock's script waits at the node")
)

// DefaultLimit is the time a leg of the SDK gives one call when its settings
// name none.
const DefaultLimit = time.Minute

// mempoolRead is the most entries of a mempool that one call of Fund reads
// for a funding that waits. A mempool of more is read over several calls.
const mempoolRead = 5_000

// mempoolKept is the time after which what a leg read of the mempool for a
// script is of no more use: the first call of Fund, for any script, that
// comes later than that after the last call that named the script drops it.
// Until such a call the leg holds it.
const mempoolKept = 10 * time.Minute

// mempool is what a leg keeps of its node's mempool between calls of Fund:
// for each script, in hex, the entries read and found not to hold it.
type mempool struct {
	mu   sync.Mutex
	read map[string]*cleared
}

// cleared holds the identifiers of the entries read for one script, found
// not to hold its bytes and still listed at the last call, and the time of
// that call. An identifier names one set of outputs for ever, so such an
// entry is not read again.
type cleared struct {
	ids  map[[32]byte]struct{}
	used time.Time
}

// identifier returns the 32 bytes of an identifier as a node lists it.
func identifier(id string) (key [32]byte, err error) {
	if len(id) != 2*len(key) {
		return key, fmt.Errorf("the node's mempool lists %q, which is no identifier", id)
	}
	if _, err := hex.Decode(key[:], []byte(id)); err != nil {
		return key, fmt.Errorf("the node's mempool lists %q, which is no identifier", id)
	}
	return key, nil
}

// served returns the bytes of a transaction as the node serves them, in hex, and
// none for one it serves no more: one whose outputs are all spent, on a node
// without a transaction index, and one that left the mempool. The bytes are
// not parsed: anyone can pay a script with a transaction of any form.
func served(ctx context.Context, n otherchain.Node, txid string) (string, error) {
	reply, err := n.Call(ctx, "getrawtransaction", txid)
	if refusal := (*rpc.Error)(nil); errors.As(err, &refusal) && refusal.Code == rpc.CodeInvalidAddressOrKey {
		return "", nil
	} else if err != nil {
		return "", err
	}
	var raw string
	if err := json.Unmarshal(reply, &raw); err != nil {
		return "", fmt.Errorf("the bytes of %s: %w", txid, err)
	}
	return raw, nil
}

// pooled refuses while an entry of the node's mempool holds the script's
// bytes: a record put back to before its funding holds no outpoint to ask
// for, and the read of the blocks sees no funding that waits. It reads at
// most mempoolRead entries in one call and keeps the ones that do not hold
// the script, so a mempool of any size is read over several calls, and it
// refuses with ErrFundingWaits and otherchain.ErrMempoolUnread while a call
// leaves an entry of its list unread. Every call takes the list anew and
// reads each entry not kept, wherever the node lists it, so an entry that
// came between two calls is read by the next. An entry the node serves no
// more is an entry not read: a transaction that pays the script may have
// taken its place since the list, which the next call's list names. A call
// that the node's error or its own time ends answers that error alone, and
// what it read is kept then too.
func (m *mempool) pooled(ctx context.Context, n otherchain.Node, script []byte) error {
	want := hex.EncodeToString(script)
	m.mu.Lock()
	for s, c := range m.read {
		if time.Since(c.used) > mempoolKept {
			delete(m.read, s)
		}
	}
	kept := m.read[want]
	delete(m.read, want) // a second call on the script while this one runs reads for itself
	m.mu.Unlock()
	if kept == nil {
		kept = &cleared{}
	}
	defer func() {
		kept.used = time.Now()
		m.mu.Lock()
		if m.read == nil {
			m.read = map[string]*cleared{}
		}
		// A call that ran beside this one read entries too, and what it found
		// holds as well as what this one did.
		if beside := m.read[want]; beside != nil {
			if kept.ids == nil {
				kept.ids = map[[32]byte]struct{}{}
			}
			maps.Copy(kept.ids, beside.ids)
		}
		m.read[want] = kept
		m.mu.Unlock()
	}()
	reply, err := n.Call(ctx, "getrawmempool")
	if err != nil {
		return err
	}
	var ids []string
	if err := json.Unmarshal(reply, &ids); err != nil {
		return fmt.Errorf("the node's mempool: %w", err)
	}
	// The entries kept that the mempool lists no more are kept no longer.
	listed, unread := make(map[[32]byte]struct{}, min(len(kept.ids), len(ids))), []string(nil)
	for _, id := range ids {
		key, err := identifier(id)
		if err != nil {
			return err
		}
		if _, ok := kept.ids[key]; ok {
			listed[key] = struct{}{}
		} else {
			unread = append(unread, id)
		}
	}
	kept.ids = listed
	left := max(len(unread)-mempoolRead, 0)
	for _, id := range unread[:len(unread)-left] {
		raw, err := served(ctx, n, id)
		if err != nil {
			return fmt.Errorf("the mempool entry %s: %w", id, err)
		}
		if raw == "" {
			left++
			continue
		}
		if strings.Contains(strings.ToLower(raw), want) {
			return fmt.Errorf("%w: %s", ErrFundingWaits, id)
		}
		key, _ := identifier(id)
		kept.ids[key] = struct{}{}
	}
	if left > 0 {
		return fmt.Errorf("%w: %w: %d of the mempool's %d entries were not read", ErrFundingWaits, otherchain.ErrMempoolUnread, left, len(ids))
	}
	return nil
}

// timed is a leg that ends every call in its own time, as the contract of Leg
// asks: limit, and no more than half of what the pass has left, so that after
// calls a node did not answer the pass can still send to the other node. The
// time bounds the node's answers; a signer and a note run to their own end.
type timed struct {
	leg   Leg
	limit time.Duration
}

// within returns the context of one call.
func (t timed) within(ctx context.Context) (context.Context, context.CancelFunc) {
	limit := t.limit
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline)/2)
	}
	return context.WithTimeout(ctx, limit)
}

func (t timed) Tip(ctx context.Context, of Side) (Tip, error) {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Tip(ctx, of)
}

func (t timed) KeyHash(ctx context.Context) ([]byte, error) {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.KeyHash(ctx)
}

func (t timed) Find(ctx context.Context, c Contract, from int64) ([]Found, error) {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Find(ctx, c, from)
}

func (t timed) Holds(ctx context.Context, txid string, index uint32) (bool, error) {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Holds(ctx, txid, index)
}

func (t timed) Audit(ctx context.Context, c Contract, at Found, toLock int64) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Audit(ctx, c, at, toLock)
}

func (t timed) Fund(ctx context.Context, c Contract, pair *lockpair.Lock, read Tip, note Note) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Fund(ctx, c, pair, read, note)
}

func (t timed) Send(ctx context.Context, rawHex string) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Send(ctx, rawHex)
}

func (t timed) Claim(ctx context.Context, c Contract, at Found, secret [32]byte, inclusion int64, note Note) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Claim(ctx, c, at, secret, inclusion, note)
}

func (t timed) ClaimPublic(ctx context.Context, c Contract, at Found, secret [32]byte, note Note) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.ClaimPublic(ctx, c, at, secret, note)
}

func (t timed) Raise(ctx context.Context, c Contract, at Found, waiting string, note Note) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Raise(ctx, c, at, waiting, note)
}

func (t timed) Refund(ctx context.Context, c Contract, at Found, last string, note Note) error {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Refund(ctx, c, at, last, note)
}

func (t timed) Spend(ctx context.Context, c Contract, at Found) (Spent, error) {
	ctx, cancel := t.within(ctx)
	defer cancel()
	return t.leg.Spend(ctx, c, at)
}

// branchOf names the branch as packages htlc and otherchain report it.
func branchOf(refund bool) Branch {
	if refund {
		return BranchRefund
	}
	return BranchClaim
}

// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
)

// rbench is a responder with its two scripted chains, its store on disk and
// its clock. An initiator's bench on the same two chains answers its request:
// that machine draws the secret, and a case steps it or plays its part by hand.
type rbench struct {
	t      *testing.T
	ini    *bench
	i, r   *scripted
	dir    string
	m      *ResponderMachine
	key    []byte
	secret [32]byte
	terms  Terms
	id     ID
}

// keyed is a scripted chain under the responder's own key on Soqucoin.
type keyed struct {
	*scripted
	hash []byte
}

func (k keyed) KeyHash(context.Context) ([]byte, error) {
	k.calls["keyhash"]++
	return k.hash, k.fail["keyhash"]
}

// newResponder returns a responder that gives half a coin of one chain for
// 250 coins of another, both on regtest, with no swap yet.
func newResponder(t *testing.T, gives, wants lockpair.Chain) *rbench {
	t.Helper()
	ini := newBench(t, gives, wants)
	b := &rbench{t: t, ini: ini, i: ini.i, r: ini.r, dir: filepath.Join(t.TempDir(), "taker"), key: fill(0x21, 32)}
	key, err := otherchain.NewKey(b.key)
	if err != nil {
		t.Fatal(err)
	}
	// The request names the responder's key of this swap on the chain that is not Soqucoin.
	if hash := key.KeyHash(); gives == lockpair.Soqucoin {
		ini.req.RefundKeyHash = hash[:]
	} else {
		ini.req.ClaimKeyHash = hash[:]
	}
	b.i.onSend, b.r.onSend = b.onDisk, b.onDisk
	b.restart()
	return b
}

// restart opens the store again and makes a new machine.
func (b *rbench) restart() {
	b.t.Helper()
	s, err := OpenStore(b.dir, testPassphrase)
	if err != nil {
		b.t.Fatal(err)
	}
	soq := b.ini.req.ClaimKeyHash
	if b.r.chain == lockpair.Soqucoin {
		soq = b.ini.req.RefundKeyHash
	}
	fi, fr := figures[b.i.chain], figures[b.r.chain]
	b.m = &ResponderMachine{Party{I: Chain{keyed{b.i, soq}, fi[0], fi[1]}, R: Chain{keyed{b.r, soq}, fr[0], fr[1]}, Store: s,
		Now: func() time.Time { return b.ini.clock }}}
}

// onDisk fails the case when bytes reach a node and neither party's record on
// disk holds them.
func (b *rbench) onDisk(txid, raw string) {
	b.t.Helper()
	for _, s := range []*Store{b.m.Store, b.ini.m.Store} {
		r, err := s.Get(b.id)
		if err != nil {
			continue
		}
		for _, e := range r.Entries {
			if e.TxID == txid && (e.Raw == raw || r.Claims[txid] == raw) {
				return
			}
		}
	}
	b.t.Errorf("transaction %s reached a node and no record on disk holds it", txid)
}

// accept takes the request as the initiator and accepts its terms.
func (b *rbench) accept() {
	b.t.Helper()
	b.ini.take()
	b.terms, b.secret = b.ini.terms, *b.ini.rec().Secret
	id, err := b.m.Accept(context.Background(), b.ini.offer, b.ini.req, b.terms, b.key)
	if err != nil {
		b.t.Fatalf("Accept: %v", err)
	}
	if b.id = id; id != b.ini.id {
		b.t.Fatalf("Accept returned %s for the terms %s", id, b.ini.id)
	}
}

func (b *rbench) rec() *Record {
	b.t.Helper()
	r, err := b.m.Store.Get(b.id)
	if err != nil {
		b.t.Fatalf("Get: %v", err)
	}
	return r
}

// step makes one pass and fails the case on an error.
func (b *rbench) step() State {
	b.t.Helper()
	state, err := b.m.Step(context.Background(), b.id)
	if err != nil {
		b.t.Fatalf("Step: %v (state %q)", err, state)
	}
	return state
}

// want makes one pass and fails the case on another state.
func (b *rbench) want(state State) {
	b.t.Helper()
	if got := b.step(); got != state {
		b.t.Fatalf("state %q, want %q; chain I sent %v, chain R sent %v", got, state, b.i.events, b.r.events)
	}
}

func (b *rbench) kinds() []string {
	var kinds []string
	for _, e := range b.rec().Entries {
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

// spacing is each chain's target block interval in seconds, as package
// lockpair holds it.
var spacing = map[lockpair.Chain]int64{lockpair.Soqucoin: 60, lockpair.Litecoin: 150, lockpair.Bitcoin: 600}

// lockI is the initiator's funding of lock I, played by hand: an output of a
// value in the next block, then at a depth. At depth 0 it waits in no block.
// Chain R makes its blocks of the same time: the pair of lock heights is
// planned for two chains that both run.
func (b *rbench) lockI(value, depth int64) Found {
	f := Found{TxID: fmt.Sprintf("%064x", 0xa100+len(b.i.outs[LockI])+len(b.i.pool)), Value: value, Raw: rawPublic}
	b.i.pool = append(b.i.pool, pending{LockI, f})
	b.r.mine(depth * spacing[b.i.chain] / spacing[b.r.chain])
	if b.i.mine(depth); depth == 0 {
		return f
	}
	return b.i.outs[LockI][len(b.i.outs[LockI])-1]
}

// fundings is how many fundings of lock R were signed, and how many times
// recorded bytes were handed to node R.
func (b *rbench) fundings() int { return b.r.calls["signed:fund"] + len(b.r.sent) }

// The attack on a responder is on the coin it sends. Lock I is drawn up so
// that the party funds lock R against a coin that will never be its own: short,
// shallow, spent, changed in a field, or paired so that the initiator can
// claim late and still take lock I back.

// Row 2: an initiator funds, shows a lock below its depth and pulls the funding.
func TestRow02LockIBelowDepth(t *testing.T) {
	b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.accept()
	b.lockI(b.terms.Initiator.Amount, 0)
	for depth := int64(0); depth < b.i.depth; depth++ {
		if state := b.step(); state != StateWatching || b.fundings() != 0 {
			t.Fatalf("with lock I at %d confirmations: state %q, %d fundings", depth, state, b.fundings())
		}
		if b.i.mine(1); depth%3 == 2 {
			b.r.mine(1)
		}
	}
	b.want(StateFunding)
	if b.fundings() != 1 || !slices.Equal(b.r.events, []string{"fund"}) {
		t.Fatalf("with lock I at its depth: %d fundings, chain R was sent %v", b.fundings(), b.r.events)
	}
}

// refusals are the locks and readings a responder sends no coin against.
// Each is set after the terms are stored. closes marks those that end a swap
// with nothing signed: the pair of lock heights can no longer hold.
var refusals = []struct {
	name   string
	closes bool
	set    func(b *rbench)
}{
	{"no output pays the script of the terms", false, func(b *rbench) {}},
	{"a value below the amount", false, func(b *rbench) { b.lockI(b.terms.Initiator.Amount-1, 30) }},
	{"an output a block already spends", false, func(b *rbench) {
		b.i.spends[outpoint(b.lockI(b.terms.Initiator.Amount, 30))] = Spent{TxID: txRefund, Height: b.i.tip, Block: blockHash(b.i.tip)}
	}},
	{"an output a waiting spend takes", false, func(b *rbench) {
		b.i.spends[outpoint(b.lockI(b.terms.Initiator.Amount, 30))] = Spent{TxID: txRefund}
	}},
	{"a funding one block below the depth", false, func(b *rbench) { b.lockI(b.terms.Initiator.Amount, 29) }},
	{"a first output below the depth and a second that passes", false, func(b *rbench) {
		b.lockI(b.terms.Initiator.Amount, 1)
		b.i.outs[LockI] = append(b.i.outs[LockI], Found{TxID: txFunding, Value: b.terms.Initiator.Amount, Height: b.i.tip - 40, Block: block, Raw: rawPublic})
	}},
	{"the audit of lock I refuses", false, func(b *rbench) {
		b.lockI(b.terms.Initiator.Amount, 30)
		b.i.fail["audit"] = errNotFunded
	}},
	{"the node of chain I gives no tip", false, func(b *rbench) {
		b.lockI(b.terms.Initiator.Amount, 30)
		b.i.fail["tip"] = errScripted
	}},
	{"the node of chain I does not read the blocks", false, func(b *rbench) {
		b.lockI(b.terms.Initiator.Amount, 30)
		b.i.fail["find"] = errScripted
	}},
	{"the node of chain R gives no tip", false, func(b *rbench) {
		b.lockI(b.terms.Initiator.Amount, 30)
		b.r.fail["tip"] = errScripted
	}},
	{"the node of chain R does not read the blocks", false, func(b *rbench) {
		b.lockI(b.terms.Initiator.Amount, 30)
		b.r.fail["find"] = errScripted
	}},
	{"row 19: one block less than twice the depth and the inclusion before lock R's height", true, func(b *rbench) {
		b.lockI(b.terms.Initiator.Amount, 30)
		b.r.tip = b.terms.Responder.LockHeight - 2*(12+6) + 1
	}},
	{"row 19: both lock heights are behind the tips", true, func(b *rbench) {
		b.lockI(b.terms.Initiator.Amount, 30)
		b.i.tip, b.r.tip = b.terms.Initiator.LockHeight+1, b.terms.Responder.LockHeight+1
		b.i.outs[LockI][0].Height = b.i.tip - 40
	}},
	{"the pair of lock heights no longer holds, and lock I still passes its audit", true, func(b *rbench) {
		lock := b.lockI(b.terms.Initiator.Amount, 30)
		at := b.ini.clock
		for {
			li, lr := b.m.pair(b.terms.Initiator, b.terms.Responder, Tip{Height: b.i.tip}, Tip{Height: b.r.tip}, at)
			if lockpair.Check(li, lr, at) != nil {
				break
			}
			b.i.tip++
		}
		if err := b.i.Audit(context.Background(), Contract{Terms: b.terms, Lock: LockI}, lock, 30+10); err != nil {
			b.t.Fatalf("the case is to leave lock I passing its audit: %v", err)
		}
	}},
}

// Rows 3 and 19: in every case no funding is signed, no recorded funding is
// sent and the record holds no intent to fund.
func TestRow03And19TheResponderSendsNoCoin(t *testing.T) {
	for _, c := range refusals {
		t.Run(c.name, func(t *testing.T) {
			b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
			b.accept()
			c.set(b)
			for range 4 {
				_, _ = b.m.Step(context.Background(), b.id) // an error of a node ends a pass and sends nothing
			}
			if kinds := b.kinds(); b.fundings() != 0 || len(b.r.events) != 0 || slices.Contains(kinds, EntryFundIntent) {
				t.Fatalf("%d fundings, chain R was sent %v, the record holds %v", b.fundings(), b.r.events, kinds)
			}
			if closed := b.rec().Closed(); closed != c.closes {
				t.Fatalf("the swap is closed: %v, want %v", closed, c.closes)
			}
		})
	}

	t.Run("a recorded funding is sent again under the same checks", func(t *testing.T) {
		for _, c := range refusals[1:] {
			b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
			b.accept()
			lock := b.lockI(b.terms.Initiator.Amount, 30)
			b.r.stop["fund"] = true
			if _, err := b.m.Step(context.Background(), b.id); err == nil || b.r.calls["signed:fund"] != 1 || len(b.r.events) != 0 {
				t.Fatalf("%s: the funding was to be signed and not sent: %v, chain R was sent %v", c.name, err, b.r.events)
			}
			// The lock that stood is gone, and the case's own takes its place.
			b.i.outs[LockI] = nil
			delete(b.i.spends, outpoint(lock))
			c.set(b)
			for range 4 {
				_, _ = b.m.Step(context.Background(), b.id)
			}
			if len(b.r.sent) != 0 || len(b.r.events) != 0 || b.r.calls["signed:fund"] != 1 || b.rec().Closed() {
				t.Fatalf("%s: chain R was sent %v (%d sends), %d fundings signed", c.name, b.r.events, len(b.r.sent), b.r.calls["signed:fund"])
			}
		}
	})

	t.Run("a lock that passes every check is funded once, its note and its intent on disk first", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.accept()
		lock := b.lockI(b.terms.Initiator.Amount, 30)
		b.r.tip = b.terms.Responder.LockHeight - 2*(12+6) // the last block the pair holds at
		b.want(StateFunding)
		b.want(StateFunding)
		r := b.rec()
		if got, want := b.kinds(), []string{EntryLockSeen, EntryFundIntent, EntryFunded}; !slices.Equal(got, want) ||
			r.Entries[0].TxID != lock.TxID || r.Entries[0].Height != lock.Height || b.fundings() != 1 {
			t.Fatalf("the record holds %v, want %v with the note of lock I; %d fundings", got, want, b.fundings())
		}
		// The leg is handed lock I as the pass read it, for its own check after it signs.
		if p := b.r.pairs; len(p) != 1 || p[0] == nil || p[0].Tip != b.i.tip || p[0].LockHeight != b.terms.Initiator.LockHeight ||
			p[0].Depth != 30 || p[0].Inclusion != 10 || !p[0].ReadAt.Equal(b.ini.clock) {
			t.Fatalf("the leg was handed %+v as lock I", p)
		}
		b.r.mine(1)
		b.want(StateLocked)
	})
}

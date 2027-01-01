// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// The machines run here against scripted chains: a leg whose blocks, mempool
// and refusals a case sets. Each case of the abort table is one such script.

var (
	errScripted  = errors.New("scripted: the node gives no answer")
	errStopped   = fmt.Errorf("scripted: the process stopped before the send: %w", ErrUnsent)
	errNotFunded = errors.New("scripted: no unspent output at the outpoint")
	errShallow   = errors.New("scripted: the funding is below the depth")
	errTooNear   = errors.New("scripted: the lock height is too near the tip")
	errEarly     = errors.New("scripted: the tip is below the lock height")
	// errOtherChain: the leg is not of the chain and network a reading is for.
	errOtherChain = errors.New("scripted: the node is of another chain or network")
	// errNotWaiting: a raise names a transaction the node does not hold.
	errNotWaiting = errors.New("scripted: the transaction to raise does not wait at the node")
	// errConflict: a child of a claim whose later child the node holds.
	errConflict = errors.New("scripted: the node holds a later child of the claim")
	// errNoReplacement: a spend waits, and the chain's nodes replace none.
	errNoReplacement = errors.New("scripted: a spend of the output waits and is not replaced")
	// errTipMoved: a funding was asked for at another tip than the node's.
	errTipMoved = errors.New("scripted: the node's tip is not the one the lock was searched for at")
)

// figures are the depth and the inclusion a party runs each chain under, the
// floors of package lockpair.
var figures = map[lockpair.Chain][2]int64{
	lockpair.Soqucoin: {30, 10}, lockpair.Litecoin: {12, 6}, lockpair.Bitcoin: {6, 3},
}

var genesis = map[lockpair.Chain]string{
	lockpair.Soqucoin: types.Regtest.GenesisHash, lockpair.Litecoin: litecoinRegtest, lockpair.Bitcoin: bitcoinRegtest,
}

// pending is a funding that waits in the scripted mempool.
type pending struct {
	lock  Which
	found Found
}

// scripted is a chain whose answers a case sets.
type scripted struct {
	chain      lockpair.Chain
	tip, depth int64
	// outs are the outputs of each lock's script that blocks hold, pool the
	// fundings that wait, and spends the spend of an outpoint.
	outs   map[Which][]Found
	pool   []pending
	spends map[string]Spent
	// fail is the answer of a method by its name, stop ends a signing method
	// after its note and before its send, and stuck keeps waiting spends out
	// of every block. lost ends a signing method with the node's error after
	// its note: "reply" where the node took the transaction and its answer
	// did not come back, "bytes" where the transaction did not arrive.
	fail  map[string]error
	stop  map[string]bool
	lost  map[string]string
	stuck bool
	// effects is what sending a transaction's bytes does. calls counts by
	// name: "secret" every call that was handed the secret, "signed:x" every
	// transaction of a kind, and "fund", "send", "raise", "refund" and "keyhash"
	// every call of that method, refused or not. events is what reached the
	// node, in order.
	effects map[string]func()
	calls   map[string]int
	// reads counts the calls that read the node, by name.
	reads map[string]int
	// held are the transactions that reached the node. Sent again they change
	// nothing; a case that drops one from the node deletes it here.
	held   map[string]bool
	events []string
	sent   []string
	raised []string
	// onSend runs as bytes reach the node, before as a transaction is signed.
	onSend func(txid, raw string)
	before func(method string)
	// strict refuses an outpoint no block holds, as a node does. refunds names
	// the output each signed refund spends, and misused each refund a machine
	// handed to the refund of another output. refused counts the calls a
	// machine made through counting that the chain answered with an error it
	// reads nothing from.
	strict  bool
	refunds map[string]string
	misused []string
	refused int
	// pairs is lock I as each call of Fund was handed it, nil from an initiator.
	pairs []*lockpair.Lock
	// parents names, for the bytes of each raise that is a child, the
	// transaction it spends: a node takes no child whose parent it does not hold.
	parents map[string]string
	// children are the bytes of the raises of a claim on Soqucoin, in the order
	// signed, and ids their identifiers. There every raise spends the claim and
	// takes the place of the raise before, so a node that holds a later one
	// refuses an earlier.
	children []string
	ids      map[string]string
}

// refuse returns the answer a case set for a call.
func (l *scripted) refuse(call string) error { return l.fail[call] }

// counting is a scripted chain as a machine calls it. It counts in refused
// every call the chain answers with an error other than ErrNoLock and
// ErrNoSpend, whatever the cause: a failure a case set, an output no block
// holds, an audit's refusal. By the Leg contract a machine reads nothing of
// the chain from any of them.
type counting struct{ *scripted }

func (c counting) count(err error) error {
	if err != nil && !errors.Is(err, ErrNoLock) && !errors.Is(err, ErrNoSpend) {
		c.refused++
	}
	return err
}

func (c counting) Tip(ctx context.Context, of Side) (Tip, error) {
	tip, err := c.scripted.Tip(ctx, of)
	return tip, c.count(err)
}

func (c counting) Find(ctx context.Context, k Contract, from int64) ([]Found, error) {
	found, err := c.scripted.Find(ctx, k, from)
	return found, c.count(err)
}

func (c counting) Holds(ctx context.Context, txid string, index uint32) (bool, error) {
	held, err := c.scripted.Holds(ctx, txid, index)
	return held, c.count(err)
}

func (c counting) Audit(ctx context.Context, k Contract, at Found, toLock int64) error {
	return c.count(c.scripted.Audit(ctx, k, at, toLock))
}

func (c counting) Fund(ctx context.Context, k Contract, pair *lockpair.Lock, read Tip, note Note) error {
	return c.count(c.scripted.Fund(ctx, k, pair, read, note))
}

func (c counting) Send(ctx context.Context, raw string) error {
	return c.count(c.scripted.Send(ctx, raw))
}

func (c counting) Claim(ctx context.Context, k Contract, at Found, secret [32]byte, inclusion int64, note Note) error {
	return c.count(c.scripted.Claim(ctx, k, at, secret, inclusion, note))
}

func (c counting) ClaimPublic(ctx context.Context, k Contract, at Found, secret [32]byte, note Note) error {
	return c.count(c.scripted.ClaimPublic(ctx, k, at, secret, note))
}

func (c counting) Raise(ctx context.Context, k Contract, at Found, waiting string, note Note) error {
	return c.count(c.scripted.Raise(ctx, k, at, waiting, note))
}

func (c counting) Refund(ctx context.Context, k Contract, at Found, last string, note Note) error {
	return c.count(c.scripted.Refund(ctx, k, at, last, note))
}

func (c counting) Spend(ctx context.Context, k Contract, at Found) (Spent, error) {
	s, err := c.scripted.Spend(ctx, k, at)
	return s, c.count(err)
}

func newScripted(chain lockpair.Chain, tip int64) *scripted {
	return &scripted{chain: chain, tip: tip, depth: figures[chain][0], outs: map[Which][]Found{}, spends: map[string]Spent{},
		fail: map[string]error{}, stop: map[string]bool{}, lost: map[string]string{}, effects: map[string]func(){}, calls: map[string]int{}, reads: map[string]int{}, held: map[string]bool{},
		refunds: map[string]string{}, parents: map[string]string{}, ids: map[string]string{}}
}

func outpoint(f Found) string { return fmt.Sprintf("%s:%d", f.TxID, f.Index) }

// missing reports, on a strict chain, an output of a lock that no block holds.
func (l *scripted) missing(c Contract, at Found) bool {
	return l.strict && !slices.ContainsFunc(l.outs[c.Lock], func(f Found) bool { return outpoint(f) == outpoint(at) })
}

func blockHash(height int64) string { return fmt.Sprintf("%064x", height) }

func lockOf(c Contract) Lock {
	if c.Lock == LockI {
		return c.Terms.Initiator
	}
	return c.Terms.Responder
}

// mine adds n blocks. The first takes the fundings that wait and, unless the
// chain is stuck, the spends that wait.
func (l *scripted) mine(n int64) {
	for ; n > 0; n-- {
		l.tip++
		for _, p := range l.pool {
			p.found.Height, p.found.Block = l.tip, blockHash(l.tip)
			l.outs[p.lock] = append(l.outs[p.lock], p.found)
		}
		l.pool = nil
		for at, s := range l.spends {
			if s.Height == 0 && !l.stuck {
				s.Height, s.Block = l.tip, blockHash(l.tip)
				l.spends[at] = s
			}
		}
	}
}

// sign makes a transaction of a kind, hands it to note, and sends it unless
// the case stops the process there. The bytes of a claim hold the secret.
func (l *scripted) sign(what string, index uint32, extra []byte, note Note, effect func(txid, raw string)) error {
	if l.before != nil {
		l.before(what)
	}
	if err := l.refuse(what); err != nil {
		return err
	}
	l.calls["signed:"+what]++
	seed := fmt.Appendf(nil, "%s %s %d ", l.chain, what, len(l.effects))
	sum := sha256.Sum256(seed)
	txid, raw := hex.EncodeToString(sum[:]), hex.EncodeToString(append(seed, extra...))
	l.effects[raw] = func() {
		if l.held[txid] {
			return
		}
		l.held[txid] = true
		if l.onSend != nil {
			l.onSend(txid, raw)
		}
		l.events = append(l.events, what)
		effect(txid, raw)
	}
	if err := note(txid, index, raw); err != nil {
		return err
	}
	if l.stop[what] {
		return errStopped
	}
	if l.lost[what] != "bytes" {
		l.effects[raw]()
	}
	if l.lost[what] != "" {
		return errScripted
	}
	return nil
}

func (l *scripted) Tip(_ context.Context, of Side) (Tip, error) {
	l.reads["tip"]++
	if of.Chain != l.chain || of.Network != genesis[l.chain] {
		return Tip{}, errOtherChain
	}
	return Tip{Height: l.tip, Hash: blockHash(l.tip)}, l.refuse("tip")
}

// evict drops the spend of an output that waits from the node.
func (l *scripted) evict(at Found) {
	delete(l.held, l.spends[outpoint(at)].TxID)
	delete(l.spends, outpoint(at))
}

func (l *scripted) KeyHash(context.Context) ([]byte, error) {
	l.calls["keyhash"]++
	return fill(0x40, 32), l.fail["keyhash"]
}

func (l *scripted) Find(_ context.Context, c Contract, _ int64) ([]Found, error) {
	l.reads["find"]++
	if err := l.refuse("find"); err != nil {
		return nil, err
	}
	var found []Found
	for _, f := range l.outs[c.Lock] {
		if f.Value >= lockOf(c).Amount {
			found = append(found, f)
		}
	}
	if len(found) == 0 {
		return nil, ErrNoLock
	}
	return found, nil
}

func (l *scripted) Holds(_ context.Context, txid string, index uint32) (bool, error) {
	l.reads["holds"]++
	for _, p := range l.pool {
		if p.found.TxID == txid && p.found.Index == index {
			return true, l.refuse("holds")
		}
	}
	return false, l.refuse("holds")
}

func (l *scripted) Audit(_ context.Context, c Contract, at Found, toLock int64) error {
	l.reads["audit"]++
	l.calls["audit"]++
	_, spent := l.spends[outpoint(at)]
	switch lock := lockOf(c); {
	case l.fail["audit"] != nil:
		return l.refuse("audit")
	case spent || at.Height == 0 || l.missing(c, at):
		return errNotFunded
	case l.tip-at.Height+1 < l.depth:
		return errShallow
	case lock.LockHeight-l.tip < toLock:
		return fmt.Errorf("%w: %d blocks left, want %d", errTooNear, lock.LockHeight-l.tip, toLock)
	}
	return nil
}

// Fund signs nothing while a funding of the lock waits at the node, nor when
// the node's tip is not the one handed over, as the legs of the SDK check
// before they sign.
func (l *scripted) Fund(_ context.Context, c Contract, pair *lockpair.Lock, read Tip, note Note) error {
	l.calls["fund"]++
	l.pairs = append(l.pairs, pair)
	if slices.ContainsFunc(l.pool, func(p pending) bool { return p.lock == c.Lock }) {
		return fmt.Errorf("%w: %w", ErrUnsent, ErrFundingWaits)
	}
	if read != (Tip{Height: l.tip, Hash: blockHash(l.tip)}) {
		return fmt.Errorf("%w: %w", ErrUnsent, errTipMoved)
	}
	return l.sign("fund", 1, nil, note, func(txid, raw string) {
		l.pool = append(l.pool, pending{c.Lock, Found{TxID: txid, Index: 1, Value: lockOf(c).Amount, Raw: raw}})
	})
}

// late is a leg whose node gets a block just after each search of its blocks:
// what waited at the search is in that block when the leg reads what waits.
type late struct {
	Leg
	chain *scripted
}

func (l late) Find(ctx context.Context, c Contract, from int64) ([]Found, error) {
	found, err := l.Leg.Find(ctx, c, from)
	l.chain.mine(1)
	return found, err
}

func (l *scripted) Send(_ context.Context, raw string) error {
	l.calls["send"]++
	if err := l.refuse("send"); err != nil {
		return err
	}
	if parent, child := l.parents[raw]; child && !l.held[parent] {
		return errNotWaiting
	}
	for _, later := range l.children[slices.Index(l.children, raw)+1:] {
		if slices.Contains(l.children, raw) && l.held[l.ids[later]] {
			return errConflict
		}
	}
	l.sent = append(l.sent, raw)
	if effect := l.effects[raw]; effect != nil {
		effect()
	}
	return nil
}

func (l *scripted) Claim(ctx context.Context, c Contract, at Found, secret [32]byte, inclusion int64, note Note) error {
	l.calls["secret"]++
	if err := l.Audit(ctx, c, at, l.depth+inclusion); err != nil {
		return err
	}
	return l.sign("claim", 0, secret[:], note, func(txid, _ string) {
		l.spends[outpoint(at)] = Spent{TxID: txid, Secret: &secret}
	})
}

func (l *scripted) ClaimPublic(_ context.Context, c Contract, at Found, secret [32]byte, note Note) error {
	l.calls["secret"]++
	if s, spent := l.spends[outpoint(at)]; (spent && s.Height > 0) || l.missing(c, at) {
		return errNotFunded
	} else if spent && l.chain != lockpair.Bitcoin && l.chain != lockpair.Soqucoin {
		// otherchain.RedeemPublicSecret: a Litecoin or Dogecoin node names no
		// waiting spend and replaces none.
		return errNoReplacement
	}
	return l.sign("claim-public", 0, secret[:], note, func(txid, _ string) {
		l.spends[outpoint(at)] = Spent{TxID: txid, Secret: &secret}
	})
}

func (l *scripted) Raise(_ context.Context, _ Contract, at Found, waiting string, note Note) error {
	l.calls["raise"]++
	l.raised = append(l.raised, waiting)
	if !l.held[waiting] {
		return errNotWaiting
	}
	was := l.spends[outpoint(at)]
	var extra []byte
	if l.chain == lockpair.Bitcoin {
		extra = was.Secret[:]
	}
	noted := func(txid string, index uint32, raw string) error {
		switch l.chain {
		case lockpair.Bitcoin: // the claim signed again
		case lockpair.Soqucoin: // a child of the claim, in the place of the child before
			l.parents[raw], l.ids[raw] = was.TxID, txid
			l.children = append(l.children, raw)
		default: // a child of the transaction before
			l.parents[raw] = waiting
		}
		return note(txid, index, raw)
	}
	return l.sign("raise", 0, extra, noted, func(txid, raw string) {
		if l.chain == lockpair.Bitcoin {
			was.TxID = txid
			l.spends[outpoint(at)] = was
		}
		for _, before := range l.children[:max(slices.Index(l.children, raw), 0)] {
			delete(l.held, l.ids[before])
		}
	})
}

func (l *scripted) Refund(_ context.Context, c Contract, at Found, last string, note Note) error {
	l.calls["refund"]++
	if last != "" && l.refunds[last] != outpoint(at) {
		l.misused = append(l.misused, fmt.Sprintf("a refund of %.8s was handed to the refund of %.8s", l.refunds[last], outpoint(at)))
	}
	if s, spent := l.spends[outpoint(at)]; (spent && (s.Height > 0 || named(s).Branch == BranchClaim)) || l.missing(c, at) {
		return errNotFunded
	}
	if l.tip < lockOf(c).LockHeight {
		return errEarly
	}
	noted := func(txid string, index uint32, raw string) error {
		l.refunds[raw] = outpoint(at)
		return note(txid, index, raw)
	}
	return l.sign("refund", 0, []byte(last), noted, func(txid, _ string) {
		l.spends[outpoint(at)] = Spent{TxID: txid}
	})
}

func (l *scripted) Spend(_ context.Context, c Contract, at Found) (Spent, error) {
	l.reads["spend"]++
	if err := l.refuse("spend"); err != nil {
		return Spent{}, err
	}
	if l.missing(c, at) {
		return Spent{}, errNotFunded
	}
	s, spent := l.spends[outpoint(at)]
	if !spent {
		return Spent{}, ErrNoSpend
	}
	return named(s), nil
}

// named is a spend as a leg answers it: with its branch. A spend a test set
// with no branch is a claim when it shows the secret and a refund when it
// shows none; a test of a spend whose branch and secret disagree names both.
func named(s Spent) Spent {
	if s.Branch == 0 && s.Secret != nil {
		s.Branch = BranchClaim
	} else if s.Branch == 0 {
		s.Branch = BranchRefund
	}
	return s
}

// bench is an initiator with its two scripted chains, its store on disk and
// its clock.
type bench struct {
	t     *testing.T
	i, r  *scripted
	dir   string
	m     *InitiatorMachine
	clock time.Time
	offer Offer
	req   Request
	terms Terms
	id    ID
}

// newBench returns an initiator that gives 250 coins of one chain for half a
// coin of another, both on regtest, with no swap yet.
func newBench(t *testing.T, gives, wants lockpair.Chain) *bench {
	t.Helper()
	fastStretch(t)
	b := &bench{t: t, dir: filepath.Join(t.TempDir(), "swaps"), clock: time.Unix(1_800_000_000, 0),
		i: newScripted(gives, 150_000), r: newScripted(wants, 3_000)}
	b.i.onSend, b.r.onSend = b.onDisk, b.onDisk
	b.restart()
	b.offer = Offer{Version: Version, Gives: Side{Chain: gives, Network: genesis[gives], Amount: 25_000_000_000},
		Wants: Side{Chain: wants, Network: genesis[wants], Amount: 50_000_000}, AnswerSeconds: 600,
		Expires: b.clock.Unix() + 3_600, Boards: []string{"board.example"}, OfferKeyHash: [32]byte(fill(0x90, 32))}
	id, err := b.offer.ID()
	if err != nil {
		t.Fatal(err)
	}
	b.req = Request{OfferID: id, ClaimKeyHash: fill(0x10, keyHashLen(gives)), RefundKeyHash: fill(0xa0, keyHashLen(wants)),
		AnswerBy: b.clock.Unix() + 600}
	return b
}

// restart opens the store again and makes a new machine: all a process has
// after a stop is the directory.
func (b *bench) restart() {
	b.t.Helper()
	s, err := OpenStore(b.dir, testPassphrase)
	if err != nil {
		b.t.Fatal(err)
	}
	fi, fr := figures[b.i.chain], figures[b.r.chain]
	b.m = &InitiatorMachine{Party: Party{I: Chain{b.i, fi[0], fi[1]}, R: Chain{b.r, fr[0], fr[1]}, Store: s,
		Now: func() time.Time { return b.clock }}}
}

// onDisk fails the case when bytes reach a node and the record on disk does
// not hold them: every transaction is written before it is sent.
func (b *bench) onDisk(txid, raw string) {
	b.t.Helper()
	r := b.rec()
	for _, e := range r.Entries {
		if e.TxID == txid && (e.Raw == raw || r.Claims[txid] == raw) {
			return
		}
	}
	b.t.Errorf("transaction %s reached a node and the record on disk does not hold it", txid)
}

func (b *bench) take() {
	b.t.Helper()
	terms, err := b.m.Take(context.Background(), b.offer, b.req)
	if err != nil {
		b.t.Fatalf("Take: %v", err)
	}
	b.terms = terms
	if b.id, err = terms.ID(); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) rec() *Record {
	b.t.Helper()
	r, err := b.m.Store.Get(b.id)
	if err != nil {
		b.t.Fatalf("Get: %v", err)
	}
	return r
}

// step makes one pass and fails the case on an error.
func (b *bench) step() State {
	b.t.Helper()
	state, err := b.m.Step(context.Background(), b.id)
	if err != nil {
		b.t.Fatalf("Step: %v (state %q)", err, state)
	}
	return state
}

// want makes one pass and fails the case on another state.
func (b *bench) want(state State) {
	b.t.Helper()
	if got := b.step(); got != state {
		b.t.Fatalf("state %q, want %q; chain I sent %v, chain R sent %v", got, state, b.i.events, b.r.events)
	}
}

// locked takes the request and brings lock I to its depth.
func (b *bench) locked() Found {
	b.t.Helper()
	b.take()
	b.want(StateFunding)
	b.i.mine(b.i.depth)
	b.want(StateLocked)
	return b.i.outs[LockI][0]
}

// lockR is the responder's funding of lock R: an output of a value in the
// next block, then at a depth.
func (b *bench) lockR(value, depth int64) Found {
	f := Found{TxID: fmt.Sprintf("%064x", 0xb200+len(b.r.outs[LockR])), Index: 1, Value: value, Raw: rawPublic}
	b.r.pool = append(b.r.pool, pending{LockR, f})
	b.r.mine(depth)
	return b.r.outs[LockR][len(b.r.outs[LockR])-1]
}

// secrets is how many calls of either leg were handed the secret.
func (b *bench) secrets() int { return b.i.calls["secret"] + b.r.calls["secret"] }

// kinds returns the kinds of the record's entries, in order.
func (b *bench) kinds() []string {
	var kinds []string
	for _, e := range b.rec().Entries {
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

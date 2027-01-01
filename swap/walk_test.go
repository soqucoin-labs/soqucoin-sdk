// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// The walk of the initiator's machine. It builds every shape of record the
// machine writes, the shapes only a stop or a lost entry leaves, and some that
// no pass writes (a later note of another output of lock R, an entry with no
// funding before it), and steps each under every reading of the two nodes,
// for each pair of walkPairs. After every pass it holds the machine to its
// rules, which it works out from the scripted chains alone:
//
//	1. the secret reaches a leg for the first time only on a pass that made
//	   every check of the first show;
//	2. no refund of lock I goes while a signed claim of lock R can land, before
//	   a closing entry and after one, and none before the period after a swap
//	   closed complete;
//	3. a closed swap answers its closed state and sends nothing but the refund
//	   of an output of lock I, and a withdrawal writes nothing to it;
//	4. every output of lock I the party's key can take back is taken back once
//	   the chain allows it, and a recorded refund's bytes are used only for the
//	   output they spend;
//	5. with the secret public, lock R is claimed on every pass where node R
//	   answers, whatever chain I answers;
//	6. one step a pass, in the record before it is taken, an error from a pass
//	   whose write the store did not take, and no panic;
//	7. the funding goes, the first time or again, only on a pass where node R
//	   answered every call the pass made of it: none came back with an error
//	   other than ErrNoLock and ErrNoSpend (counting);
//	8. no funding goes, the first time or again, on a pass that began with the
//	   record holding the secret as shown, a signed claim of lock R, or an
//	   intent that names another output of lock R than the one noted last.
//	   Every record of the walk with such an intent holds a signed claim too;
//	   TestNoFundingOnceTheSecretIsShownOrAClaimIsSigned steps one with none;
//	9. a record with refunds signed ahead gives, pass by pass, the state, the
//	   error, the calls, the sends and the entries of the record without them.
//
// A cell runs its reading for a pass the store takes no write on, then for
// four passes. Then what was read leaves: the order of the outputs turns, the
// spends go, both nodes fall silent for a pass, the outputs go. Then the nodes
// answer again, another's spend of lock R is back, the store takes no write
// for one more pass, both chains grow and the period passes, and no output of
// lock I may be left.

// spent is the state of one output of a lock.
type spent int

const (
	unspent       spent = iota
	refundWaits         // a spend that shows no secret, in no block
	refundShallow       // in a block below the depth
	refundDeep          // in a block at the depth
	claimWaits          // a spend that shows the secret, in no block
	claimShallow
	claimDeep
)

var spends = []spent{unspent, refundWaits, refundShallow, refundDeep, claimWaits, claimShallow, claimDeep}

// readI is what node I answers. fail is the call that gives no answer: tip,
// find, spend, audit, holds, or sends for every transaction it is handed.
// outs are the outputs of lock I in the chain's order, A the one the record
// funded and B another, in the states a and b. tip is 0 below the lock height,
// 1 past it and 2 as it stood when the terms were stored. shallow puts A below
// the depth, and pooled leaves the funding in the mempool.
type readI struct {
	fail            string
	outs            string
	a, b            spent
	tip             int
	shallow, pooled bool
}

// readR is what node R answers. outs are the outputs of lock R, L the one a
// record notes and M another, L in the state l and M in the state m. twin
// makes M the other output of L's funding. other gives a spend that shows the
// secret another identifier than the record's claim. late leaves less than
// the depth and the inclusion before the lock height, and shallow puts L below
// the depth. early puts the tip where it stood when the terms were stored: the
// pair of lock heights still has its room, and a funding can go.
type readR struct {
	fail                 string
	outs                 string
	l, m                 spent
	other, twin          bool
	late, shallow, early bool
}

func readingsI() []readI {
	all := []readI{{fail: "tip", outs: "A"}, {fail: "find", outs: "A"}, {fail: "spend", outs: "A", tip: 1}, {fail: "spend", outs: "AB", tip: 1},
		{fail: "audit", outs: "A"}, {fail: "holds"}, {fail: "sends", tip: 2}, {fail: "sends", outs: "A", tip: 1}, {fail: "sends", outs: "AB", tip: 1},
		{tip: 2}, {tip: 1}, {tip: 2, pooled: true}, {outs: "A", shallow: true}, {outs: "A", shallow: true, tip: 1}}
	for _, a := range spends {
		all = append(all, readI{outs: "A", a: a}, readI{outs: "A", a: a, tip: 1})
		for _, b := range []spent{unspent, refundWaits, refundDeep, claimDeep} {
			all = append(all, readI{outs: "AB", a: a, b: b, tip: 1}, readI{outs: "BA", a: a, b: b, tip: 1})
		}
	}
	for _, a := range []spent{unspent, claimWaits, claimDeep} {
		all = append(all, readI{outs: "AB", a: a}, readI{outs: "BA", a: a, b: claimDeep})
	}
	return all
}

func readingsR() []readR {
	all := []readR{{fail: "tip", outs: "L"}, {fail: "tip", outs: "L", l: refundDeep}, {fail: "find", outs: "L"}, {fail: "spend", outs: "L"}, {fail: "audit", outs: "L"},
		{fail: "sends", outs: "L"}, {fail: "sends", outs: "L", l: claimWaits},
		{}, {outs: "L", late: true}, {outs: "L", shallow: true}, {outs: "L", l: claimWaits, other: true}, {outs: "L", l: claimDeep, other: true}}
	for _, l := range spends {
		all = append(all, readR{outs: "L", l: l})
	}
	for _, l := range []spent{unspent, claimWaits, refundDeep} {
		all = append(all, readR{outs: "LM", l: l}, readR{outs: "ML", l: l})
	}
	// Another's spend took M at its depth, and L stands or holds the party's claim.
	all = append(all, readR{outs: "LM", m: refundDeep}, readR{outs: "LM", m: refundDeep, twin: true},
		readR{outs: "ML", l: claimWaits, m: refundDeep})
	// The tip as the terms were stored at: the funding can go.
	return append(all, readR{early: true}, readR{outs: "L", early: true}, readR{fail: "find", outs: "L", early: true},
		readR{fail: "tip", outs: "L", early: true}, readR{fail: "spend", outs: "L", early: true})
}

// shapes are the records, each a list of entries: fi the intent to fund, fu
// the funding, ls lock R noted, ci the intent to claim, cl a signed claim, c2
// a claim signed again (a raise on Bitcoin, a public claim anywhere), sR
// and sI the secret seen on lock R and on lock I, ra a raise, rf and rB a
// signed refund of output A and of output B, rH a refund of output A signed at
// the height a reorganisation then gave its block, lM a note of output M of
// lock R, wd withdrawn, and xC, xD, xF and xL closed clean, complete, refunded
// and lost.
var shapes = []string{
	"", "fi", "fi fu", "fi fu ls", "fi fu ls ci", "fi fu ls ci cl", "fi fu ls ci cl sR", "fi fu ls ci cl sR ra", "fi fu ls ci cl sR c2",
	"fi fu rf", "fi fu rf rB", "fi fu rB", "fi fu rH", "fi fu ls ci cl rf xF",
	// The pairs only a stop or a lost entry leaves.
	"fi fu sI", "fi fu sR", "fi fu ls sI", "fi fu ls ci sI", "fi fu ls ci rf", "fi fu ls ci cl rf", "fi fu rf sI", "fi fu rf sI ls ci cl",
	// Closed.
	"wd xC", "fi xC", "fi fu ls ci cl sR xD", "fi fu ls ci cl sR xD rf", "fi fu rf xF", "fi fu sI xL", "fi fu ls ci cl sI xL", "fi fu sI xL rB",
	// The records no pass writes: a later note of another output of lock R than
	// the claim's, and a swap closed lost, or a secret seen, with no funding.
	"fi fu ls ci cl lM", "fi fu ls ci cl lM sI xL", "fi fu ls ci cl lM rf xF", "xL", "sR",
}

func walkID(n byte) string    { return hex.EncodeToString(fill(n, 32)) }
func walkRaw(s string) string { return hex.EncodeToString([]byte(s)) }

var (
	walkA, walkB             = walkID(0xa1), walkID(0xb1)
	walkL, walkM             = walkID(0xc1), walkID(0xc2)
	walkRefundA, walkRefundB = walkID(0xd1), walkID(0xd2)
	walkTakenA, walkTakenB   = walkID(0xe1), walkID(0xe2)
	walkClaim, walkOther     = walkID(0xf1), walkID(0xf2)
	walkRefundR, walkRaise   = walkID(0xf3), walkID(0xf4)
	walkTakenM, walkAgain    = walkID(0xf5), walkID(0xf6)
)

// walk holds what every cell starts from: a record as Take stored it. files
// are the records of its cells, by path, and refused the paths the store's
// writes fail at, each with the count of the writes it refused.
type walk struct {
	base    Record
	root    string
	clock   time.Time
	pair    [2]lockpair.Chain
	files   sync.Map
	refused sync.Map
	parted  sync.Once
}

// held is a record in memory as the store's stat sees it: a file of mode 0600.
type held struct{ size int64 }

func (h held) Name() string     { return "" }
func (h held) Size() int64      { return h.size }
func (held) Mode() fs.FileMode  { return 0o600 }
func (held) ModTime() time.Time { return time.Time{} }
func (held) IsDir() bool        { return false }
func (held) Sys() any           { return nil }

// newWalk takes one request, then keeps the records of its cells in memory in
// the place of the store's files for the test: a cell never loses power, and
// the file system is the store's own tests'.
func newWalk(t *testing.T, pair [2]lockpair.Chain) *walk {
	t.Helper()
	b := newBench(t, pair[0], pair[1])
	b.take()
	w := &walk{base: *b.rec(), root: t.TempDir(), clock: b.clock, pair: pair}
	dir, write, stat, read, fast := syncDir, writeFile, statFile, readFile, stretch
	t.Cleanup(func() { syncDir, writeFile, statFile, readFile, stretch = dir, write, stat, read, fast })
	syncDir = func(string) error { return nil }
	stretch = func(pass, salt []byte, k kdf) []byte { // the bench's, without its count: the cells run side by side
		sum := sha256.Sum256(fmt.Append(pass, salt, k))
		return sum[:]
	}
	writeFile = func(path string, data []byte, _ os.FileMode) error {
		if n, ok := w.refused.Load(path); ok {
			*n.(*int)++
			return errScripted
		}
		w.files.Store(path, slices.Clone(data))
		return nil
	}
	statFile = func(path string) (fs.FileInfo, error) {
		if data, ok := w.files.Load(path); ok {
			return held{int64(len(data.([]byte)))}, nil
		}
		return nil, fs.ErrNotExist
	}
	readFile = func(path string) ([]byte, error) {
		data, _ := w.files.Load(path)
		return data.([]byte), nil
	}
	return w
}

// entries builds the record of a shape around the outputs a and b of lock I
// and l and m of lock R.
func (w *walk) entries(shape string, a, b, l, m Found) ([]Entry, map[string]string) {
	var entries []Entry
	claims := map[string]string{}
	closed := func(outcome string) Entry {
		return Entry{Kind: EntryClosed, Outcome: outcome, Height: 1, Block: blockHash(1)}
	}
	for _, token := range strings.Fields(shape) {
		var e Entry
		switch token {
		case "fi":
			e = Entry{Kind: EntryFundIntent, Lock: LockI}
		case "fu":
			e = Entry{Kind: EntryFunded, Lock: LockI, TxID: a.TxID, Index: a.Index, Raw: a.Raw}
		case "ls":
			e = Entry{Kind: EntryLockSeen, Lock: LockR, TxID: l.TxID, Index: l.Index, Value: l.Value, Height: l.Height, Block: l.Block, Raw: l.Raw}
		case "lM":
			e = Entry{Kind: EntryLockSeen, Lock: LockR, TxID: m.TxID, Index: m.Index, Value: m.Value, Height: m.Height, Block: m.Block, Raw: m.Raw}
		case "ci":
			e = Entry{Kind: EntryClaimIntent, Lock: LockR, TxID: l.TxID, Index: l.Index}
		case "cl":
			e = Entry{Kind: EntryClaim, Lock: LockR, TxID: walkClaim, Height: 1}
			claims[walkClaim] = walkRaw("claim")
		case "c2":
			e = Entry{Kind: EntryClaim, Lock: LockR, TxID: walkAgain, Height: 2}
			claims[walkAgain] = walkRaw("claim again")
		case "sR":
			e = Entry{Kind: EntrySecretSeen, Lock: LockR, TxID: walkClaim}
		case "sI":
			e = Entry{Kind: EntrySecretSeen, Lock: LockI, TxID: walkTakenA}
		case "ra":
			e = Entry{Kind: EntryRaise, Lock: LockR, TxID: walkRaise, Spends: walkClaim, Height: 2, Raw: walkRaw("raise")}
		case "rf":
			e = Entry{Kind: EntryRefund, Lock: LockI, TxID: walkRefundA, Spends: a.TxID, Index: a.Index, Height: 1, Raw: walkRaw("refund A")}
		case "rH":
			e = Entry{Kind: EntryRefund, Lock: LockI, TxID: walkRefundA, Spends: a.TxID, Index: a.Index, Height: a.Height, Raw: walkRaw("refund A")}
		case "rB":
			e = Entry{Kind: EntryRefund, Lock: LockI, TxID: walkRefundB, Spends: b.TxID, Index: b.Index, Height: 1, Raw: walkRaw("refund B")}
		case "wd":
			e = Entry{Kind: EntryWithdrawn}
		case "xC":
			e = closed(OutcomeClean)
		case "xD":
			e = closed(OutcomeComplete)
		case "xF":
			e = closed(OutcomeRefunded)
		case "xL":
			e = closed(OutcomeLost)
		default:
			panic("walk: no such entry: " + token)
		}
		e.Time = w.clock.Unix()
		entries = append(entries, e)
	}
	return entries, claims
}

// put sets the spend of an output: refund is the identifier of a spend that
// shows no secret, claim of one that shows it.
func (l *scripted) put(f Found, s spent, refund, claim string, secret *[32]byte) {
	if s == unspent {
		return
	}
	sp := Spent{TxID: refund}
	if s >= claimWaits {
		sp = Spent{TxID: claim, Secret: secret}
	}
	switch s {
	case refundShallow, claimShallow:
		sp.Height = l.tip
	case refundDeep, claimDeep:
		sp.Height = l.tip - l.depth + 1
	}
	if sp.Height > 0 {
		sp.Block = blockHash(sp.Height)
	} else {
		l.held[sp.TxID] = true
	}
	l.spends[outpoint(f)] = sp
}

// crafted gives the bytes of a transaction the walk wrote into a record the
// effect a signed one has: sent while the node can take it, it reaches the node.
func (l *scripted) crafted(what, txid, raw string, can func() bool, effect func()) {
	l.effects[raw] = func() {
		if l.held[txid] || !can() {
			return
		}
		l.held[txid] = true
		if l.onSend != nil {
			l.onSend(txid, raw)
		}
		l.events = append(l.events, what)
		effect()
	}
}

func (l *scripted) deep(height int64) bool { return height > 0 && l.tip-height+1 >= l.depth }

func (l *scripted) silent(calls ...string) bool {
	return slices.ContainsFunc(calls, func(c string) bool { return l.fail[c] != nil })
}

func (l *scripted) drop() {
	for at, s := range l.spends {
		delete(l.held, s.TxID)
		delete(l.spends, at)
	}
}

func silence(l *scripted, call string) {
	switch call {
	case "":
	case "sends":
		for _, c := range []string{"fund", "refund", "send", "claim", "claim-public", "raise"} {
			l.fail[c] = errScripted
		}
	default:
		l.fail[call] = errScripted
	}
}

// cell runs one record under one reading of each node and returns the rules
// it broke, each named by its number. A record with a funding is run a second
// time with refunds signed ahead in it, of both outputs of lock I and in the
// bytes the scripted node takes as their refunds: two after the funding and
// one as the last entry.
func (w *walk) cell(t *testing.T, store *Store, shape string, ri readI, rr readR) []string {
	t.Helper()
	bad, plain := w.run(t, store, shape, ri, rr, false)
	if !strings.Contains(shape, "fu") {
		return bad
	}
	again, ahead := w.run(t, store, shape, ri, rr, true)
	if !slices.Equal(plain, ahead) {
		again = append(again, "9: a record with copies signed ahead took another pass than the record without")
		w.differs(t, plain, ahead)
	}
	for _, rule := range again {
		if !slices.Contains(bad, rule) {
			bad = append(bad, rule)
		}
	}
	return bad
}

// differs logs, once a walk, the first pass two runs of a cell part at.
func (w *walk) differs(t *testing.T, plain, ahead []string) {
	t.Helper()
	w.parted.Do(func() {
		for n := range min(len(plain), len(ahead)) {
			if plain[n] != ahead[n] {
				t.Logf("the first pass that differs:\n\twith copies: %s\n\twithout:     %s", ahead[n], plain[n])
				return
			}
		}
		t.Logf("%d passes with copies and %d without", len(ahead), len(plain))
	})
}

// run is one run of a cell. trace holds, for each pass, the state, the error,
// what reached each node, the bytes each was handed again, the count of every
// call of each leg by its name and the entries the pass wrote.
func (w *walk) run(t *testing.T, store *Store, shape string, ri readI, rr readR, ahead bool) (bad, trace []string) {
	t.Helper()
	b := &bench{t: t, clock: w.clock, i: newScripted(w.pair[0], 0), r: newScripted(w.pair[1], 0), id: w.base.ID, terms: w.base.Terms}
	fi, fr := figures[w.pair[0]], figures[w.pair[1]]
	b.m = &InitiatorMachine{Party: Party{I: Chain{b.i, fi[0], fi[1]}, R: Chain{counting{b.r}, fr[0], fr[1]}, Store: store,
		Now: func() time.Time { return b.clock }}}
	defer w.files.Delete(store.path(b.id))
	broke := func(format string, a ...any) {
		if s := fmt.Sprintf(format, a...); !slices.Contains(bad, s) {
			bad = append(bad, s)
		}
	}
	// get opens the record as the store holds it, once for each write of it.
	var read []byte
	var opened *Record
	get := func() *Record {
		data, _ := w.files.Load(store.path(b.id))
		if d := data.([]byte); opened == nil || &d[0] != &read[0] {
			r, err := store.open(b.id, d)
			if err != nil {
				t.Fatalf("%s: the record is not read: %v", shape, err)
			}
			read, opened = d, r
		}
		return opened
	}
	onDisk := func(txid, raw string) {
		r := get()
		if !slices.ContainsFunc(r.Entries, func(e Entry) bool { return e.TxID == txid && (e.Raw == raw || r.Claims[txid] == raw) }) {
			broke("6: a transaction reached a node and the record on disk does not hold it")
		}
	}
	b.i.strict, b.r.strict, b.i.onSend, b.r.onSend = true, true, onDisk, onDisk
	secret, lockI, lockR := w.base.Secret, w.base.Terms.Initiator, w.base.Terms.Responder

	// Chain I.
	b.i.tip = []int64{lockI.LockHeight - 20, lockI.LockHeight + 5, w.base.TipI.Height}[ri.tip]
	at := b.i.tip - b.i.depth + 1
	fa := Found{TxID: walkA, Index: 1, Value: lockI.Amount, Height: at, Block: blockHash(at), Raw: walkRaw("fund A")}
	fb := Found{TxID: walkB, Index: 0, Value: lockI.Amount, Height: at, Block: blockHash(at), Raw: walkRaw("fund B")}
	if ri.shallow {
		fa.Height, fa.Block = b.i.tip, blockHash(b.i.tip)
	}
	var outsI []Found
	for _, name := range ri.outs {
		if name == 'A' {
			outsI = append(outsI, fa)
			b.i.put(fa, ri.a, walkRefundA, walkTakenA, secret)
			b.i.held[walkA] = true
		} else {
			outsI = append(outsI, fb)
			b.i.put(fb, ri.b, walkRefundB, walkTakenB, secret)
		}
	}
	b.i.outs[LockI] = slices.Clone(outsI)
	if ri.pooled {
		pooled := fa
		pooled.Height, pooled.Block = 0, ""
		b.i.pool, b.i.held[walkA] = []pending{{LockI, pooled}}, true
	}
	b.i.refunds[walkRaw("refund A")], b.i.refunds[walkRaw("refund B")] = outpoint(fa), outpoint(fb)
	b.i.crafted("fund", walkA, fa.Raw, func() bool { return true }, func() {
		pooled := fa
		pooled.Height, pooled.Block = 0, ""
		b.i.pool = append(b.i.pool, pending{LockI, pooled})
	})
	silence(b.i, ri.fail)

	// Chain R.
	margin := b.r.depth + figures[w.pair[1]][1]
	b.r.tip = lockR.LockHeight - margin - 5
	if rr.early {
		b.r.tip = w.base.TipR.Height
	}
	at = b.r.tip - b.r.depth + 1
	if rr.shallow {
		at = b.r.tip
	}
	if rr.late {
		b.r.tip = lockR.LockHeight - 3
	}
	fl := Found{TxID: walkL, Index: 1, Value: lockR.Amount, Height: at, Block: blockHash(at), Raw: walkRaw("fund L")}
	fm := Found{TxID: walkM, Index: 1, Value: lockR.Amount, Height: at, Block: blockHash(at), Raw: walkRaw("fund M")}
	if rr.twin {
		fm.TxID, fm.Index, fm.Raw = fl.TxID, 0, fl.Raw
	}
	var outsR []Found
	for _, name := range rr.outs {
		if name == 'L' {
			claim := walkClaim
			if rr.other {
				claim = walkOther
			}
			outsR = append(outsR, fl)
			b.r.put(fl, rr.l, walkRefundR, claim, secret)
		} else {
			outsR = append(outsR, fm)
			b.r.put(fm, rr.m, walkTakenM, walkOther, secret)
		}
	}
	b.r.outs[LockR] = slices.Clone(outsR)
	takenR := maps.Clone(b.r.spends)
	cr := Contract{Terms: w.base.Terms, Lock: LockR}
	b.r.crafted("claim", walkClaim, walkRaw("claim"), func() bool {
		_, taken := b.r.spends[outpoint(fl)]
		return !b.r.missing(cr, fl) && !taken
	}, func() { b.r.spends[outpoint(fl)] = Spent{TxID: walkClaim, Secret: secret} })
	b.r.crafted("raise", walkRaise, walkRaw("raise"), func() bool { return b.r.held[walkClaim] }, func() {})
	// A claim signed again spends L as the first does, and a node that replaces
	// a spend that waits takes it in the place of the first.
	b.r.crafted("claim", walkAgain, walkRaw("claim again"), func() bool {
		s, taken := b.r.spends[outpoint(fl)]
		replaces := w.pair[1] == lockpair.Bitcoin || w.pair[1] == lockpair.Soqucoin
		return !b.r.missing(cr, fl) && (!taken || (replaces && s.TxID == walkClaim && s.Height == 0))
	}, func() { b.r.spends[outpoint(fl)] = Spent{TxID: walkAgain, Secret: secret} })
	silence(b.r, rr.fail)

	rec := w.base
	rec.Entries, rec.Claims = w.entries(shape, fa, fb, fl, fm)
	if ahead {
		at := slices.IndexFunc(rec.Entries, func(e Entry) bool { return e.Kind == EntryFunded }) + 1
		rec.Entries = slices.Insert(rec.Entries, at,
			Entry{Kind: EntryRefundAhead, Lock: LockI, Time: w.clock.Unix(), TxID: walkRefundA, Spends: fa.TxID, Index: fa.Index, Raw: walkRaw("refund A")},
			Entry{Kind: EntryRefundAhead, Lock: LockI, Time: w.clock.Unix(), TxID: walkRefundB, Spends: fb.TxID, Index: fb.Index, Raw: walkRaw("refund B")})
		// And one written last, after whatever the shape signed or closed with.
		rec.Entries = append(rec.Entries, rec.Entries[at])
	}
	// Sealed and written as Create does, without its reading of the directory.
	data, err := store.seal(&rec)
	if err == nil {
		err = store.write(&rec, data)
	}
	if err != nil {
		t.Fatalf("%s: the record is not written: %v", shape, err)
	}
	period := int64(DefaultPeriod / time.Second)

	var state State
	var stepErr error
	noWrite := false
	r1 := get()
	pass := func(when string) {
		r0 := r1
		closed, public := r0.last(0, EntryClosed), r0.public()
		signed, refunded, funded := r0.last(LockR, EntryClaim) != nil, r0.last(LockI, EntryRefund) != nil, r0.last(LockI, EntryFunded) != nil
		// What the nodes hold before the pass.
		own := b.i.outs[LockI]
		answersI := !b.i.silent("tip", "find", "spend")
		shownI := answersI && slices.ContainsFunc(own, func(f Found) bool { return b.i.spends[outpoint(f)].Secret != nil })
		var target *Found
		if noted := r0.last(LockR, EntryLockSeen); noted != nil {
			target = &Found{TxID: noted.TxID, Index: noted.Index, Value: noted.Value, Height: noted.Height, Block: noted.Block, Raw: noted.Raw}
		} else if found := b.r.outs[LockR]; len(found) > 0 && !b.r.silent("tip", "find") {
			target = &found[0]
		}
		answersR := !b.r.silent("tip", "spend") && target != nil && !b.r.missing(cr, *target)
		var sR Spent
		spentR := false
		if answersR {
			sR, spentR = b.r.spends[outpoint(*target)]
		}
		shownR := spentR && sR.Secret != nil
		gone := spentR && sR.Secret == nil && b.r.deep(sR.Height)
		// A signed claim spends the output its intent names. Where a later note
		// names another, the claim can land until another's spend took the
		// intent's output at its depth, and the machine refuses the record
		// wherever lock R decides (astray).
		astray := false
		if intent := r0.last(LockR, EntryClaimIntent); intent != nil && (intent.TxID != target.TxID || intent.Index != target.Index) {
			named := Found{TxID: intent.TxID, Index: intent.Index}
			s, taken := b.r.spends[outpoint(named)]
			astray, gone = true, !b.r.silent("tip", "spend") && !b.r.missing(cr, named) && taken && s.Secret == nil && b.r.deep(s.Height)
		}
		first := answersI && answersR && !b.i.silent("audit") && !b.r.silent("audit") && funded && !refunded && len(own) == 1 && !spentR
		if first {
			_, taken := b.i.spends[outpoint(own[0])]
			first = !taken && b.i.deep(own[0].Height) && lockI.LockHeight-b.i.tip >= 1 &&
				b.r.deep(target.Height) && lockR.LockHeight-b.r.tip >= margin
		}
		eventsI, eventsR, sentI, sentR, secrets := len(b.i.events), len(b.r.events), len(b.i.sent), len(b.r.sent), b.secrets()
		refusedR := b.r.refused
		signings := func() (n int) {
			for _, l := range []*scripted{b.i, b.r} {
				for call, count := range l.calls {
					if strings.HasPrefix(call, "signed:") {
						n += count
					}
				}
			}
			return n
		}
		steps := signings()

		var err error
		func() {
			defer func() {
				if p := recover(); p != nil {
					broke("6: a pass panicked: %v", p)
				}
			}()
			state, err = b.m.Step(context.Background(), b.id)
		}()
		stepErr = err
		r1 = get()
		newI, newR := b.i.events[eventsI:], b.r.events[eventsR:]
		trace = append(trace, fmt.Sprint(when, ": ", state, " ", err, " ", newI, newR, b.i.sent[sentI:], b.r.sent[sentR:], b.i.calls, b.r.calls, b.i.reads, b.r.reads,
			machineMade(r1.Entries)[len(machineMade(r0.Entries)):]))
		reached := b.secrets() > secrets || slices.ContainsFunc(b.r.sent[sentR:], func(raw string) bool {
			return slices.ContainsFunc(r1.Entries, func(e Entry) bool { return e.Kind == EntryClaim && strings.HasSuffix(raw, r1.Claims[e.TxID]) })
		})
		refund := slices.Contains(newI, "refund")

		if reached && !public && !shownI && !shownR && !first {
			broke("1: the secret reached a leg on a pass that did not make the checks of the first show (%s)", when)
		}
		if refund && signed && (closed == nil || closed.Outcome != OutcomeComplete) && !gone {
			broke("2: a refund of lock I went while a signed claim of lock R can land (%s)", when)
		}
		if refund && closed != nil && closed.Outcome == OutcomeComplete && b.clock.Unix() < closed.Time+period {
			broke("2: a refund of lock I went before the period after a completed swap (%s)", when)
		}
		if closed != nil {
			if state != State("closed-"+closed.Outcome) {
				broke("3: a closed swap answers the state %q (%s, %v)", state, when, err != nil)
			}
			if reached || len(newR) > 0 || len(b.r.sent) > sentR || len(b.i.sent) > sentI || slices.ContainsFunc(newI, func(e string) bool { return e != "refund" }) {
				broke("3: a closed swap sent more than a refund of lock I (%s)", when)
			}
		}
		if len(b.i.misused) > 0 {
			broke("4: %s (%s)", b.i.misused[0], when)
			b.i.misused = nil
		}
		// Asked of an open swap with a funding, on a pass that leaves it open (one
		// that closes it refunded claims nothing), where node R answers every call
		// and holds lock R unspent. A record the machine refuses is not asked, nor
		// is a pass the store takes no write on.
		if closed == nil && funded && (public || shownI) && !astray && !r1.Closed() && len(b.r.fail) == 0 && answersR && !spentR && !noWrite {
			if s := b.r.spends[outpoint(*target)]; s.Secret == nil {
				broke("5: the secret is public and lock R was not claimed on a pass where node R answers (%s, state %q)", when, state)
			}
		}
		// A step is a transaction signed. Recorded bytes that go again are none.
		if signings()-steps > 1 {
			broke("6: more than one step in a pass: %v %v (%s)", newI, newR, when)
		}
		if slices.Contains(newI, "fund") && b.r.refused > refusedR {
			broke("7: the funding went on a pass where node R gave no answer to a call (%s, state %q)", when, state)
		}
		if slices.Contains(newI, "fund") && (public || signed || astray) {
			broke("8: the funding went on a pass that began with the secret shown, a claim signed or a record the machine refuses (%s, state %q)", when, state)
		}
	}

	// unwritten runs a pass the store takes no write on. What reaches a node on
	// it is in the record already (onDisk), and a pass that asked for a write
	// ends with an error.
	unwritten := func(when string) {
		n := new(int)
		w.refused.Store(store.path(b.id), n)
		noWrite = true
		pass(when)
		noWrite = false
		w.refused.Delete(store.path(b.id))
		if *n > 0 && stepErr == nil {
			broke("6: a pass went on with no error after the store took no write (%s, state %q)", when, state)
		}
	}
	unwritten("as read, and the store takes no write")
	for range 4 {
		pass("as read")
	}
	slices.Reverse(b.i.outs[LockI])
	slices.Reverse(b.r.outs[LockR])
	pass("the outputs in the other order")
	b.i.drop()
	pass("the spends of lock I gone")
	pass("the spends of lock I gone")
	b.r.drop()
	pass("the spends of lock R gone")
	pass("the spends of lock R gone")
	b.i.fail["tip"], b.r.fail["tip"] = errScripted, errScripted
	pass("both nodes silent")
	b.i.fail, b.r.fail = map[string]error{}, map[string]error{}
	b.i.outs[LockI] = nil
	delete(b.i.held, walkA)
	pass("the outputs of lock I gone")
	b.r.outs[LockR] = nil
	pass("the outputs of lock R gone")

	// The nodes answer, the outputs are back, both chains grow, the period passes.
	// Another's spend of lock R that the reading gave is back where nothing took
	// its output since, so a refund that a signed claim held is asked for.
	b.i.outs[LockI], b.r.outs[LockR], b.i.pool = slices.Clone(outsI), slices.Clone(outsR), nil
	for at, s := range takenR {
		if _, taken := b.r.spends[at]; !taken && s.Secret == nil {
			b.r.spends[at] = s
		}
	}
	b.i.held[walkA] = len(outsI) > 0
	b.i.tip = max(b.i.tip, lockI.LockHeight+5)
	unwritten("the chains grow, and the store takes no write")
	for range 2 {
		for range 4 {
			pass("the chains grow")
			b.i.mine(b.i.depth)
			b.r.mine(b.r.depth)
		}
		b.clock = b.clock.Add(DefaultPeriod + time.Second)
	}
	end := get()
	closed := end.last(0, EntryClosed)
	// Two records keep an output. One that holds no funding takes no step on an
	// output of the script: it asks for attention, and the output is the
	// operator's to take back. One that holds a signed claim of lock R, closed
	// complete apart, keeps its refund until another's spend took lock R at its
	// depth, and for good where a later note names another output than the
	// claim's: that record is refused, and is the operator's too.
	gone := false
	if noted := end.last(LockR, EntryLockSeen); noted != nil {
		at, intent := Found{TxID: noted.TxID, Index: noted.Index}, end.last(LockR, EntryClaimIntent)
		s, taken := b.r.spends[outpoint(at)]
		gone = taken && s.Secret == nil && b.r.deep(s.Height) && !b.r.missing(cr, at) &&
			(intent == nil || (intent.TxID == noted.TxID && intent.Index == noted.Index))
	}
	held := end.last(LockI, EntryFunded) == nil ||
		(end.last(LockR, EntryClaim) != nil && !gone && (closed == nil || closed.Outcome != OutcomeComplete))
	for _, f := range b.i.outs[LockI] {
		if _, taken := b.i.spends[outpoint(f)]; !taken && !held {
			broke("4: an output of lock I is left on the chain with the lock height and the period passed (state %q)", state)
		}
	}
	// A withdrawal of a closed swap writes nothing: one closed clean is given up
	// already, and any other is refused.
	if n := len(end.Entries); closed != nil {
		if err := b.m.Withdraw(b.id); (err == nil) != (closed.Outcome == OutcomeClean) {
			broke("3: a withdrawal of a swap closed %s answers an error: %v", closed.Outcome, err != nil)
		}
		if len(get().Entries) != n {
			broke("3: a withdrawal wrote to a closed record")
		}
	}
	return bad, trace
}

// store opens a store of the walk's own.
func (w *walk) store(t *testing.T, name string) *Store {
	t.Helper()
	s, err := OpenStore(filepath.Join(w.root, name), testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// walkOne runs one cell and fails on every rule it broke.
func walkOne(t *testing.T, shape string, ri readI, rr readR) {
	t.Helper()
	w := newWalk(t, soqForLitecoin)
	for _, rule := range w.cell(t, w.store(t, "one"), shape, ri, rr) {
		t.Errorf("%q, node I %+v, node R %+v: %s", shape, ri, rr, rule)
	}
}

// walkPairs are the pairs the walk steps, one for each way a scripted node R
// treats a spend of lock R that waits: a Litecoin node replaces none and a
// raise there is a child, a Soqucoin node takes a public claim in its place,
// and on a Bitcoin node a raise too is a claim signed again.
var walkPairs = [][2]lockpair.Chain{soqForLitecoin, {lockpair.Litecoin, lockpair.Soqucoin}, {lockpair.Soqucoin, lockpair.Bitcoin}}

// TestTheWalkOfTheInitiatorsMachine steps every record under every reading,
// for each pair.
func TestTheWalkOfTheInitiatorsMachine(t *testing.T) {
	for _, pair := range walkPairs {
		t.Run(string(pair[0])+" for "+string(pair[1]), func(t *testing.T) { walkAll(t, pair) })
	}
}

func walkAll(t *testing.T, pair [2]lockpair.Chain) {
	w := newWalk(t, pair)
	is, rs := readingsI(), readingsR()
	type cell struct {
		shape string
		i     readI
		r     readR
	}
	var cells []cell
	for _, shape := range shapes {
		for _, i := range is {
			for _, r := range rs {
				cells = append(cells, cell{shape, i, r})
			}
		}
	}
	defer debug.SetGCPercent(debug.SetGCPercent(400)) // the cells are short-lived garbage
	var mu sync.Mutex
	broken := map[string][]string{}
	const shards = 16
	t.Run("cells", func(t *testing.T) {
		for shard := range shards {
			t.Run(strconv.Itoa(shard), func(t *testing.T) {
				t.Parallel()
				store := w.store(t, strconv.Itoa(shard))
				for n := shard * walkEvery; n < len(cells); n += shards * walkEvery {
					c := cells[n]
					for _, rule := range w.cell(t, store, c.shape, c.i, c.r) {
						mu.Lock()
						broken[rule] = append(broken[rule], fmt.Sprintf("%q, node I %+v, node R %+v", c.shape, c.i, c.r))
						mu.Unlock()
					}
				}
			})
		}
	})
	rules := make([]string, 0, len(broken))
	for rule := range broken {
		rules = append(rules, rule)
	}
	sort.Strings(rules)
	for _, rule := range rules {
		sort.Strings(broken[rule])
		t.Errorf("%d of %d cells (every %d walked) broke rule %s\n\tfirst: %s\n\tlast:  %s", len(broken[rule]), len(cells), walkEvery, rule, broken[rule][0], broken[rule][len(broken[rule])-1])
	}
}

// The cells of the walk that broke a rule before the machine held it, each
// with the fix it stands for.

// A recorded refund spends one output, and the record names it. Its bytes go
// to the refund of that output alone, and the once-a-block rule reads it for
// that output alone. The cell: two outputs of lock I, the first taken back at
// its depth by a refund signed at the height a reorganisation then gave its
// block.
func TestARecordedRefundIsUsedOnlyForTheOutputItSpends(t *testing.T) {
	walkOne(t, "fi fu rH", readI{outs: "AB", a: refundDeep, tip: 1}, readR{outs: "L"})
	walkOne(t, "fi fu rf", readI{outs: "BA", a: refundDeep, tip: 1}, readR{outs: "L"})
	// The earlier output is unspent again after the machine went on to the later one.
	walkOne(t, "fi fu rf rB", readI{outs: "AB", b: refundWaits, tip: 1}, readR{})

	// Stepped by the machine itself. The first refund's block is at the height
	// it was signed at, and at its depth; then the tip is the one it was signed
	// at, with its block at the depth below. The second output is refunded at
	// once in both, and with none of the first refund's bytes, whether it is an
	// output of another funding or the other output of the same one.
	for i := range 4 {
		atSigning, oneFunding := i&1 == 0, i&2 != 0
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		first := b.locked()
		second := first
		if second.TxID = txFunding; oneFunding {
			second.TxID, second.Index = first.TxID, first.Index+1
		}
		b.i.outs[LockI] = append(b.i.outs[LockI], second)
		b.i.tip = b.terms.Initiator.LockHeight + b.i.depth
		b.want(StateRefunding)
		s := b.i.spends[outpoint(first)]
		if s.Height = b.i.tip - b.i.depth + 1; atSigning {
			s.Height = b.i.tip
			b.i.tip += b.i.depth - 1
		}
		s.Block = blockHash(s.Height)
		b.i.spends[outpoint(first)] = s
		b.want(StateRefunding)
		r := b.rec()
		if last := r.Entries[len(r.Entries)-1]; b.i.calls["signed:refund"] != 2 || last.Spends != second.TxID || last.Index != second.Index ||
			len(b.i.misused) != 0 || r.refundOf(first) == nil || r.refundOf(first).Raw == last.Raw {
			t.Fatalf("its block at the height of its signing: %v, one funding: %v; %d refunds signed, %v; the record holds %v",
				atSigning, oneFunding, b.i.calls["signed:refund"], b.i.misused, b.kinds())
		}
	}
}

// A closed swap answers its closed state whatever its nodes answer, and an
// output of lock I that stands again after the closing entry is taken back:
// the spend that closed the swap left the chain.
func TestAClosedSwapAnswersItsStateAndTakesBackAnOutputThatStandsAgain(t *testing.T) {
	walkOne(t, "fi fu rf xF", readI{outs: "A", a: refundDeep, tip: 1}, readR{})
	walkOne(t, "fi fu sI xL", readI{outs: "A", a: claimDeep, tip: 1}, readR{outs: "L", l: refundDeep})
	walkOne(t, "fi fu ls ci cl sR xD", readI{fail: "tip", outs: "A"}, readR{outs: "L", l: claimDeep})
	walkOne(t, "fi fu rf xF", readI{fail: "find", outs: "A"}, readR{})
}

// A secret any output of lock I shows is public: with two outputs the pass is
// on one, and the responder's claim of the other shows the secret all the same.
func TestASecretOnAnyOutputOfLockIIsPublic(t *testing.T) {
	walkOne(t, "fi fu", readI{outs: "AB", b: claimDeep, tip: 1}, readR{outs: "L"})
	walkOne(t, "fi fu ls ci rf", readI{outs: "BA", a: claimWaits, b: refundWaits, tip: 1}, readR{outs: "L"})

	// A secret that is not the swap's, on the output the pass is not on, is none:
	// the leg's answer is refused, and nothing of it is read.
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	second := b.locked()
	second.TxID = txFunding
	b.i.outs[LockI] = append(b.i.outs[LockI], second)
	wrong := [32]byte{1}
	b.i.spends[outpoint(second)] = Spent{TxID: txClaim, Height: b.i.tip, Block: blockHash(b.i.tip), Secret: &wrong}
	if state, err := b.m.Step(context.Background(), b.id); b.rec().public() || b.secrets() != 0 {
		t.Fatalf("a secret that is not the swap's is read as public: state %q, %v; the record holds %v", state, err, b.kinds())
	}
}

// A signed claim of lock R holds the refund of lock I after a swap closed lost
// or refunded as before it: an output that stands again is taken back once
// another's spend took lock R at its depth, and not while the claim can land.
func TestASignedClaimHoldsTheRefundAfterAClosingEntry(t *testing.T) {
	for _, shape := range []string{"fi fu ls ci cl sI xL", "fi fu ls ci cl rf xF"} {
		for _, l := range []spent{unspent, refundWaits, refundShallow, refundDeep, claimDeep} {
			walkOne(t, shape, readI{outs: "A", tip: 1}, readR{outs: "L", l: l})
		}
		walkOne(t, shape, readI{outs: "A", tip: 1}, readR{fail: "tip", outs: "L"})
		// No answer of node R's tip is no refund, whatever spend the node holds.
		walkOne(t, shape, readI{outs: "A", tip: 1}, readR{fail: "tip", outs: "L", l: refundDeep})
	}

	// Stepped on the bench, for both outcomes: one refund of lock I is signed
	// once another's spend took lock R at its depth, and none a block below it.
	for _, outcome := range []string{OutcomeLost, OutcomeRefunded} {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		first := b.lockR(b.offer.Wants.Amount, b.r.depth)
		r := b.rec()
		seen := Entry{Kind: EntryLockSeen, Lock: LockR, TxID: first.TxID, Index: first.Index, Value: first.Value, Height: first.Height, Block: first.Block, Raw: first.Raw}
		if err := errors.Join(
			b.m.add(r, "", seen, Entry{Kind: EntryClaimIntent, Lock: LockR, TxID: first.TxID, Index: first.Index}),
			b.m.add(r, rawClaim, Entry{Kind: EntryClaim, Lock: LockR, TxID: txClaim, Height: b.r.tip}),
			b.m.add(r, "", Entry{Kind: EntryClosed, Outcome: outcome, Height: 1, Block: blockHash(1)}),
		); err != nil {
			t.Fatal(err)
		}
		b.i.tip = b.terms.Initiator.LockHeight
		at := b.r.tip - b.r.depth + 2
		b.r.spends[outpoint(first)] = Spent{TxID: txRefund, Height: at, Block: blockHash(at)}
		for _, want := range []int{0, 1} {
			state, err := b.m.Step(context.Background(), b.id)
			if state != State("closed-"+outcome) || err != nil || b.i.calls["signed:refund"] != want {
				t.Fatalf("closed %s: state %q, %v; %d refunds signed, want %d", outcome, state, err, b.i.calls["signed:refund"], want)
			}
			b.r.mine(1)
		}
	}
}

// A swap given up is given up once: a second withdrawal writes nothing.
func TestAWithdrawalOfAClosedSwapWritesNothing(t *testing.T) {
	walkOne(t, "wd xC", readI{}, readR{})
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.take()
	for range 2 {
		if err := b.m.Withdraw(b.id); err != nil || len(b.kinds()) != 2 {
			t.Fatalf("a withdrawal: %v; the record holds %v", err, b.kinds())
		}
	}

	// A swap closed any other way is not given up: the withdrawal is refused. The
	// records hold no intent to fund, so the store's rules would take the entry.
	walkOne(t, "xL", readI{}, readR{})
	walkOne(t, "sR", readI{tip: 1}, readR{outs: "L", l: claimDeep})
	for _, outcome := range []string{OutcomeLost, OutcomeRefunded, OutcomeComplete} {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.take()
		if err := b.m.add(b.rec(), "", Entry{Kind: EntryClosed, Outcome: outcome, Height: 1, Block: blockHash(1)}); err != nil {
			t.Fatal(err)
		}
		if err := b.m.Withdraw(b.id); !errors.Is(err, ErrRecord) || len(b.kinds()) != 1 {
			t.Fatalf("a withdrawal of a swap closed %s: %v; the record holds %v", outcome, err, b.kinds())
		}
	}
}

// A public secret with no lock R noted is claimed on node R's readings when
// node I gives no answer, and when it holds no output of lock I.
func TestAPublicSecretWithNoLockNotedClaimsWithoutChainI(t *testing.T) {
	walkOne(t, "fi fu sI", readI{fail: "tip", outs: "A"}, readR{outs: "L"})
	walkOne(t, "fi fu rf sI", readI{fail: "find", outs: "A"}, readR{outs: "LM"})
	walkOne(t, "fi fu sR", readI{tip: 1}, readR{outs: "L"})
}

// A signed claim spends the output its intent names, and a later note of
// another output says nothing of it. A swap closed lost or refunded whose
// record holds such a note takes nothing of lock I back on the spend of the
// noted output: the pass answers ErrRecord, as the pass of an open swap does.
func TestALaterNoteOfAnotherOutputTakesNoRefundOfAClosedSwap(t *testing.T) {
	for _, shape := range []string{"fi fu ls ci cl lM sI xL", "fi fu ls ci cl lM rf xF"} {
		walkOne(t, shape, readI{outs: "A", tip: 1}, readR{outs: "LM", m: refundDeep})
		walkOne(t, shape, readI{outs: "A", tip: 1}, readR{outs: "LM", m: refundDeep, twin: true})
		walkOne(t, shape, readI{outs: "A", tip: 1}, readR{outs: "ML", l: claimWaits, m: refundDeep})
	}

	// Stepped on the bench. The later note is of an output of another funding,
	// then of the other output of the claim's own; another's spend took it at its
	// depth, and the output the claim spends stands.
	for i := range 4 {
		twin, outcome := i&1 != 0, []string{OutcomeLost, OutcomeRefunded}[i>>1]
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		first := b.lockR(b.offer.Wants.Amount, b.r.depth)
		second := first
		if second.TxID = txLockR; twin {
			second.TxID, second.Index = first.TxID, first.Index+1
		}
		b.r.outs[LockR] = append(b.r.outs[LockR], second)
		seen := func(f Found) Entry {
			return Entry{Kind: EntryLockSeen, Lock: LockR, TxID: f.TxID, Index: f.Index, Value: f.Value, Height: f.Height, Block: f.Block, Raw: f.Raw}
		}
		r := b.rec()
		if err := errors.Join(
			b.m.add(r, "", seen(first), Entry{Kind: EntryClaimIntent, Lock: LockR, TxID: first.TxID, Index: first.Index}),
			b.m.add(r, rawClaim, Entry{Kind: EntryClaim, Lock: LockR, TxID: txClaim, Height: b.r.tip}),
			b.m.add(r, "", seen(second), Entry{Kind: EntryClosed, Outcome: outcome, Height: 1, Block: blockHash(1)}),
		); err != nil {
			t.Fatal(err)
		}
		b.r.tip = b.terms.Responder.LockHeight + 1
		b.r.spends[outpoint(second)] = Spent{TxID: txRefund, Height: b.r.tip, Block: blockHash(b.r.tip)}
		b.r.mine(b.r.depth)
		b.i.tip = b.terms.Initiator.LockHeight
		state, err := b.m.Step(context.Background(), b.id)
		if state != State("closed-"+outcome) || !errors.Is(err, ErrRecord) || b.i.calls["signed:refund"] != 0 {
			t.Fatalf("closed %s, the other output of one funding: %v; state %q, %v; %d refunds signed", outcome, twin, state, err, b.i.calls["signed:refund"])
		}
	}
}

// A pass that cannot read lock R ends with the node's error and no state.
// Stepped on the bench: the funding left node I, the record holds the secret
// as shown and no lock R noted, and node R's find gives no answer.
func TestAPassThatCannotReadLockRSendsNoFunding(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.take()
	b.want(StateFunding)
	b.i.pool = nil
	if err := b.m.add(b.rec(), "", Entry{Kind: EntrySecretSeen, Lock: LockR, TxID: txClaim}); err != nil {
		t.Fatal(err)
	}
	b.r.fail["find"] = errScripted
	if state, err := b.m.Step(context.Background(), b.id); state != "" || !errors.Is(err, errScripted) || len(b.i.sent) != 0 {
		t.Fatalf("node R's find gives no answer: state %q, %v; %d transactions sent to node I", state, err, len(b.i.sent))
	}
}

// The funding goes, the first time or again, only for a record that holds no
// secret as shown, no signed claim of lock R, and an intent that names the
// output noted last. In each cell node I holds no output of lock I and the
// pair still has its room, so the record alone stops the funding.
func TestNoFundingOnceTheSecretIsShownOrAClaimIsSigned(t *testing.T) {
	for shape, r := range map[string]readR{
		"fi fu sI": {early: true}, "fi fu sR": {early: true}, "sR": {early: true}, // shown, and node R holds no lock R
		"fi fu ls ci cl":    {outs: "L", early: true},  // signed, and no node shows it
		"fi fu ls ci lM":    {outs: "LM", early: true}, // the intent names another output than the note
		"fi fu ls ci cl lM": {outs: "LM", early: true},
	} {
		walkOne(t, shape, readI{tip: 2}, r)
	}

	// Stepped on the bench. The funding left node I, and node R answers every call.
	lost := func(t *testing.T, more func(b *bench, l Found) error) *bench {
		t.Helper()
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.take()
		b.want(StateFunding)
		b.i.pool = nil
		l := Found{TxID: txLockR, Index: 1, Value: b.offer.Wants.Amount, Height: b.r.tip, Block: blockHash(b.r.tip), Raw: rawPublic}
		if err := more(b, l); err != nil {
			t.Fatal(err)
		}
		return b
	}
	seen := func(f Found) Entry {
		return Entry{Kind: EntryLockSeen, Lock: LockR, TxID: f.TxID, Index: f.Index, Value: f.Value, Height: f.Height, Block: f.Block, Raw: f.Raw}
	}
	intent := func(f Found) Entry { return Entry{Kind: EntryClaimIntent, Lock: LockR, TxID: f.TxID, Index: f.Index} }
	for name, more := range map[string]func(b *bench, l Found) error{
		"the secret shown, and node R holds no lock R": func(b *bench, _ Found) error {
			return b.m.add(b.rec(), "", Entry{Kind: EntrySecretSeen, Lock: LockR, TxID: txClaim})
		},
		"a claim signed that no node shows, and lock R unspent": func(b *bench, l Found) error {
			b.r.outs[LockR] = []Found{l}
			r := b.rec()
			return errors.Join(b.m.add(r, "", seen(l), intent(l)),
				b.m.add(r, rawClaim, Entry{Kind: EntryClaim, Lock: LockR, TxID: txClaim, Height: b.r.tip}))
		},
	} {
		b := lost(t, more)
		for range 2 {
			if state, err := b.m.Step(context.Background(), b.id); state != StateAttention || err != nil || len(b.i.sent) != 0 || b.secrets() != 0 {
				t.Fatalf("%s: state %q, %v; %d transactions sent to node I, the secret handed to %d calls", name, state, err, len(b.i.sent), b.secrets())
			}
		}
	}

	// A record whose intent names another output than the one noted last is
	// refused on this path as on every other, with a claim signed and with none.
	for _, signed := range []bool{false, true} {
		b := lost(t, func(b *bench, l Found) error {
			m := l
			m.TxID = txFunding
			b.r.outs[LockR] = []Found{l, m}
			r := b.rec()
			err := b.m.add(r, "", seen(l), intent(l))
			if signed {
				err = errors.Join(err, b.m.add(r, rawClaim, Entry{Kind: EntryClaim, Lock: LockR, TxID: txClaim, Height: b.r.tip}))
			}
			return errors.Join(err, b.m.add(r, "", seen(m)))
		})
		if state, err := b.m.Step(context.Background(), b.id); state != "" || !errors.Is(err, ErrRecord) || len(b.i.sent) != 0 {
			t.Fatalf("a later note of another output, a claim signed: %v; state %q, %v; %d transactions sent to node I", signed, state, err, len(b.i.sent))
		}
		// Node I gives no answer: the record is refused all the same.
		b.i.fail["tip"] = errScripted
		if _, err := b.m.Step(context.Background(), b.id); !errors.Is(err, ErrRecord) || !errors.Is(err, errScripted) {
			t.Fatalf("a later note of another output and node I silent, a claim signed: %v; %v", signed, err)
		}
	}
}

// A claim whose send answered an error counts as shown: the bytes may have
// reached the node, and the responder may hold the secret. The claim then
// leaves the node and the tip passes the margin of the first show; the next
// pass sends the claim again, with no margin. A leg that answers ErrUnsent
// says that nothing left, and that claim waits for the checks of the first show.
func TestAClaimWhoseSendAnsweredAnErrorIsPressedWithNoMargin(t *testing.T) {
	for _, what := range []string{"reply", "bytes"} {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		lock := b.lockR(b.offer.Wants.Amount, b.r.depth)
		b.r.lost["claim"] = what
		if state, err := b.m.Step(context.Background(), b.id); state != StateClaiming || !errors.Is(err, errScripted) || !b.rec().public() {
			t.Fatalf("the send lost its %s: state %q, %v; the record holds %v", what, state, err, b.kinds())
		}
		b.r.lost = map[string]string{}
		b.r.evict(lock)
		b.r.tip = b.terms.Responder.LockHeight - 3
		b.restart()
		b.want(StateClaiming)
		if s := b.r.spends[outpoint(lock)]; s.Secret == nil || b.r.calls["signed:claim"] != 1 {
			t.Fatalf("the send lost its %s: past the margin node R holds %v of lock R after %d claims signed", what, s, b.r.calls["signed:claim"])
		}
	}

	// Nothing left: the record holds the claim and no secret as shown, and past
	// the margin nothing is sent.
	b, _ := stoppedAtClaim(t)
	b.r.tip = b.terms.Responder.LockHeight - 3
	if state, err := b.m.Step(context.Background(), b.id); b.rec().public() || len(b.r.sent) != 0 || b.secrets() != 1 {
		t.Fatalf("a claim that did not leave: state %q, %v; the record holds %v, %d transactions sent to node R", state, err, b.kinds(), len(b.r.sent))
	}
}

// A pass whose write the store did not take ends with the store's error,
// whatever the pass could still do without that write. The cells: a record
// that does not hold the secret as seen reads it on a chain, in the party's
// claim of lock R one block deep, where nothing is left to sign, and in a
// spend of lock I, where the recorded claim could go again.
func TestASecretSeenTheStoreDidNotTakeEndsThePass(t *testing.T) {
	walkOne(t, "fi fu ls ci cl", readI{outs: "A"}, readR{outs: "L", l: claimShallow})
	walkOne(t, "fi fu ls ci cl", readI{outs: "A", a: claimShallow}, readR{outs: "L"})
}

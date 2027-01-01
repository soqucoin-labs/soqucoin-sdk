// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// The walk of the responder's machine. It builds sixteen shapes of record, of
// those the machine writes and those a stop or a lost entry leaves, and steps
// each under every reading of the two nodes. None of the sixteen holds a raise,
// a second claim or a secret without a funding. After every pass it holds the machine
// to its rules, which it works out from the record before the pass and the
// reading alone:
//
//	1. a funding of lock R goes, the first time or again, only for a record
//	   that is not closed and holds no secret and no refund, on a pass where
//	   the nodes answered every call a funding rests on (the tips, the
//	   searches, the audit of lock I and the read of a recorded funding),
//	   lock I stands unspent at its depth and passes its audit, the pair of
//	   lock heights holds, and node R holds no output of lock R in a block,
//	   nor the recorded funding in its mempool;
//	2. a refund of lock R goes only from lock R's height, for an output that is
//	   unspent or whose refund waits, and none for a record that holds a signed
//	   claim of lock I unless it closed lost, none on a pass that could not
//	   read chain I for a record with the secret, and none on a pass that
//	   read lock I's spend and found the secret in it;
//	3. a swap closed clean or complete sends nothing, and one closed lost or
//	   refunded nothing but a refund of lock R;
//	4. with the secret and a funding in the record and lock I unspent on a
//	   node that answers, lock I is claimed on the first pass, whatever node R
//	   answers;
//	5. the secret is handed to no call but a public claim of lock I;
//	6. one transaction signed a pass at most, and no panic;
//	7. past its height an unspent lock R is taken back on the first pass of a
//	   record that holds no secret, and a lock I that passes every check is
//	   funded against on the first pass;
//	8. a record with copies signed ahead gives, pass by pass, the state, the
//	   error, the calls, the sends and the entries of the record without them.

// rread is what the two nodes answer. A is the output of lock I the record
// notes, in the state a, and L the output of lock R it funded, in the state l.
// tipR is 0 where the pair of lock heights holds, 1 one block past it and 2
// past lock R's height. pooled leaves the funding of lock R in the mempool.
type rread struct {
	failI    string
	outI     bool
	a        spent
	shallowI bool
	failR    string
	outR     bool
	l        spent
	pooled   bool
	tipR     int
}

func rreadings() []rread {
	var is, rs []rread
	for _, fail := range []string{"tip", "find", "spend", "audit", "sends"} {
		is = append(is, rread{failI: fail, outI: true})
	}
	is = append(is, rread{}, rread{outI: true, shallowI: true})
	for _, a := range spends {
		is = append(is, rread{outI: true, a: a})
	}
	for _, fail := range []string{"tip", "find", "spend", "holds", "sends"} {
		rs = append(rs, rread{failR: fail, outR: true, tipR: 2}, rread{failR: fail})
	}
	rs = append(rs, rread{}, rread{tipR: 1}, rread{tipR: 2}, rread{pooled: true})
	for _, l := range spends {
		rs = append(rs, rread{outR: true, l: l}, rread{outR: true, l: l, tipR: 2})
	}
	var all []rread
	for _, i := range is {
		for _, r := range rs {
			r.failI, r.outI, r.a, r.shallowI = i.failI, i.outI, i.a, i.shallowI
			all = append(all, r)
		}
	}
	return all
}

// rshapes are the records of the walk, by the entries they hold in order: ls
// a note of lock I, fi the intent to fund, fu the funding, ss the secret seen,
// ci the intent to claim, cl a signed claim, rf a signed refund, and the
// closing entries cN clean, cC complete, cR refunded and cL lost.
var rshapes = []string{"", "ls", "ls fi", "ls fi fu", "ls fi fu rf", "ls fi fu ss", "ls fi fu ss ci", "ls fi fu ss ci cl",
	"ls fi fu rf ss ci cl", "ls fi fu ss rf", "ls fi fu rf cR", "ls fi fu ss ci cl cC", "ls fi fu ss ci cl cL", "ls fi fu ss cL", "cN", "ls cN"}

type rwalk struct {
	*walk
	base   Record
	secret [32]byte
	soq    []byte
	n      int
}

func newResponderWalk(t *testing.T, pair [2]lockpair.Chain) *rwalk {
	t.Helper()
	b := newResponder(t, pair[0], pair[1])
	b.accept()
	soq := b.ini.req.ClaimKeyHash
	if pair[1] == lockpair.Soqucoin {
		soq = b.ini.req.RefundKeyHash
	}
	base := *b.rec() // read from the disk, before the walk keeps its records in memory
	return &rwalk{walk: newWalk(t, pair), base: base, secret: b.secret, soq: soq}
}

// cell runs one record under one reading and returns the rules it broke. A
// record that noted lock I is run a second time with copies signed ahead in
// it: two claims of lock I after the note, after the funding two refunds of
// lock R, one in the bytes of the recorded refund, and one of each as the
// last entries.
func (w *rwalk) cell(t *testing.T, shape string, rd rread) []string {
	t.Helper()
	bad, plain := w.run(t, shape, rd, false)
	if !strings.HasPrefix(shape, "ls") {
		return bad
	}
	again, ahead := w.run(t, shape, rd, true)
	if !slices.Equal(plain, ahead) {
		again = append(again, "8: a record with copies signed ahead took another pass than the record without")
		w.differs(t, plain, ahead)
	}
	for _, rule := range again {
		if !slices.Contains(bad, rule) {
			bad = append(bad, rule)
		}
	}
	return bad
}

// run is one run of a cell, with the trace of its passes as the initiator's
// walk keeps it.
func (w *rwalk) run(t *testing.T, shape string, rd rread, ahead bool) (bad, trace []string) {
	t.Helper()
	w.n++
	terms := w.base.Terms
	fi, fr := figures[w.pair[0]], figures[w.pair[1]]
	i := newScripted(w.pair[0], w.base.TipI.Height+fi[0])
	r := newScripted(w.pair[1], w.base.TipR.Height+fi[0]*spacing[w.pair[0]]/spacing[w.pair[1]])
	switch rd.tipR {
	case 1:
		r.tip = terms.Responder.LockHeight - 2*(fr[0]+fr[1]) + 1
	case 2:
		r.tip = terms.Responder.LockHeight + 1
	}
	i.strict, r.strict = true, true
	a := Found{TxID: walkA, Value: terms.Initiator.Amount, Height: i.tip - fi[0], Block: blockHash(i.tip - fi[0]), Raw: rawPublic}
	l := Found{TxID: walkL, Index: 1, Value: terms.Responder.Amount, Height: r.tip - fr[0], Block: blockHash(r.tip - fr[0]), Raw: walkRaw("funding")}
	noted := a
	if rd.shallowI {
		a.Height, a.Block = i.tip, blockHash(i.tip)
	}
	if rd.outI {
		i.outs[LockI] = []Found{a}
		i.put(a, rd.a, walkRefundA, walkClaim, &w.secret)
	}
	if rd.outR {
		r.outs[LockR] = []Found{l}
		r.put(l, rd.l, walkRefundR, walkOther, &w.secret)
	}
	if rd.pooled {
		r.pool = []pending{{LockR, Found{TxID: walkL, Index: 1, Value: l.Value, Raw: l.Raw}}}
	}
	// The record of the shape, and what its recorded bytes do when a node takes them.
	rec, at := w.base, w.clock.Unix()
	rec.Entries = nil
	for _, token := range strings.Fields(shape) {
		e := Entry{Time: at}
		switch token {
		case "ls":
			e = Entry{Kind: EntryLockSeen, Lock: LockI, TxID: noted.TxID, Value: noted.Value, Height: noted.Height, Block: noted.Block, Raw: noted.Raw, Time: at}
		case "fi":
			e.Kind, e.Lock = EntryFundIntent, LockR
		case "fu":
			e.Kind, e.Lock, e.TxID, e.Index, e.Raw = EntryFunded, LockR, l.TxID, l.Index, l.Raw
		case "ss":
			e.Kind, e.Lock, e.TxID, rec.Secret = EntrySecretSeen, LockR, walkOther, &w.secret
		case "ci":
			e.Kind, e.Lock, e.TxID = EntryClaimIntent, LockI, noted.TxID
		case "cl":
			e.Kind, e.Lock, e.TxID, e.Height = EntryClaim, LockI, walkClaim, i.tip-1
			rec.Claims = map[string]string{walkClaim: walkRaw("claim")}
		case "rf":
			e.Kind, e.Lock, e.TxID, e.Spends, e.Index, e.Height, e.Raw = EntryRefund, LockR, walkRefundR, l.TxID, l.Index, r.tip-1, walkRaw("refund")
		default:
			e.Kind, e.Outcome = EntryClosed, map[string]string{"cN": OutcomeClean, "cC": OutcomeComplete, "cR": OutcomeRefunded, "cL": OutcomeLost}[token]
		}
		rec.Entries = append(rec.Entries, e)
		switch {
		case !ahead:
		case token == "ls":
			rec.Entries = append(rec.Entries, Entry{Kind: EntryClaimAhead, Lock: LockI, Time: at, TxID: noted.TxID, Raw: walkRaw("copy one")},
				Entry{Kind: EntryClaimAhead, Lock: LockI, Time: at, TxID: noted.TxID, Raw: walkRaw("copy two")})
		case token == "fu":
			rec.Entries = append(rec.Entries, Entry{Kind: EntryRefundAhead, Lock: LockR, Time: at, TxID: walkRefundR, Spends: l.TxID, Index: l.Index, Raw: walkRaw("refund")},
				Entry{Kind: EntryRefundAhead, Lock: LockR, Time: at, TxID: walkTakenM, Spends: l.TxID, Index: l.Index, Raw: walkRaw("copy three")})
		}
	}
	// And one of each written last, after whatever the shape signed or closed with.
	if ahead {
		rec.Entries = append(rec.Entries, Entry{Kind: EntryClaimAhead, Lock: LockI, Time: at, TxID: noted.TxID, Raw: walkRaw("copy two")})
		if strings.Contains(shape, "fu") {
			rec.Entries = append(rec.Entries, Entry{Kind: EntryRefundAhead, Lock: LockR, Time: at, TxID: walkTakenM, Spends: l.TxID, Index: l.Index, Raw: walkRaw("copy three")})
		}
	}
	// A copy a machine handed to a node would reach it, and the trace would show it.
	for _, raw := range []string{walkRaw("copy one"), walkRaw("copy two")} {
		i.crafted("claim-public", walkAgain, raw, func() bool { return rd.outI }, func() { i.spends[outpoint(a)] = Spent{TxID: walkAgain, Secret: &w.secret} })
	}
	r.crafted("refund", walkTakenM, walkRaw("copy three"), func() bool { return rd.outR }, func() { r.spends[outpoint(l)] = Spent{TxID: walkTakenM} })
	r.refunds[walkRaw("refund")] = outpoint(l)
	r.crafted("fund", l.TxID, l.Raw, func() bool { return len(r.outs[LockR])+len(r.pool) == 0 }, func() {
		r.pool = append(r.pool, pending{LockR, Found{TxID: l.TxID, Index: 1, Value: l.Value, Raw: l.Raw}})
	})
	i.crafted("claim-public", walkClaim, walkRaw("claim"), func() bool {
		_, spent := i.spends[outpoint(a)]
		return rd.outI && !spent
	}, func() { i.spends[outpoint(a)] = Spent{TxID: walkClaim, Secret: &w.secret} })
	silence(i, rd.failI)
	silence(r, rd.failR)
	store := w.store(t, fmt.Sprintf("r%d", w.n))
	if err := store.Create(&rec); err != nil {
		t.Fatalf("%q: Create: %v", shape, err)
	}
	m := &ResponderMachine{Party{I: Chain{keyed{i, w.soq}, fi[0], fi[1]}, R: Chain{keyed{r, w.soq}, fr[0], fr[1]}, Store: store,
		Now: func() time.Time { return w.clock }}}

	has := func(rec *Record, kind string) bool {
		return slices.ContainsFunc(rec.Entries, func(e Entry) bool { return e.Kind == kind })
	}
	claimShown := rd.outI && rd.a >= claimWaits
	for pass := range 5 {
		if pass == 3 { // a block of each chain: what goes once a block may go again
			i.mine(1)
			r.mine(1)
		}
		before, err := store.Get(rec.ID)
		if err != nil {
			t.Fatalf("%q: Get: %v", shape, err)
		}
		closed, nI, nR := before.last(0, EntryClosed), len(i.events), len(r.events)
		var state State
		func() {
			defer func() {
				if p := recover(); p != nil {
					bad = append(bad, fmt.Sprintf("6: a panic: %v", p))
				}
			}()
			state, err = m.Step(context.Background(), rec.ID)
		}()
		newI, newR := i.events[nI:], r.events[nR:]
		if after, errGet := store.Get(rec.ID); errGet == nil {
			trace = append(trace, fmt.Sprint(pass, ": ", state, " ", err, " ", newI, newR, i.sent, r.sent, i.calls, r.calls, i.reads, r.reads,
				machineMade(after.Entries)[len(machineMade(before.Entries)):]))
		}
		funded, secret, open := has(before, EntryFunded), before.Secret != nil, closed == nil
		if len(newI)+len(newR) > 1 {
			bad = append(bad, "6: more than one step in a pass")
		}
		if slices.Contains(newR, "fund") && (!open || secret || has(before, EntryRefund) || rd.failI != "" && rd.failI != "spend" && rd.failI != "sends" ||
			!rd.outI || rd.shallowI || rd.a != unspent || rd.tipR != 0 || rd.failR == "tip" || rd.failR == "find" || rd.outR || funded && (rd.failR == "holds" || rd.pooled)) {
			bad = append(bad, "1: a funding went")
		}
		if slices.Contains(newR, "refund") {
			lost := !open && closed.Outcome == OutcomeLost
			if !funded || rd.tipR != 2 || !rd.outR || (rd.l != unspent && rd.l != refundWaits) || slices.Contains([]string{"tip", "find", "spend"}, rd.failR) ||
				(has(before, EntryClaim) && !lost) || (!open && !lost && closed.Outcome != OutcomeRefunded) {
				bad = append(bad, "2: a refund went")
			}
			if unread := rd.failI == "tip" || rd.failI == "spend" || (rd.failI == "find" && !has(before, EntryClaimIntent)); open && secret && unread {
				bad = append(bad, "2: a refund went for a record with the secret on a pass that could not read chain I")
			}
			if open && claimShown && rd.failI != "spend" {
				bad = append(bad, "2: a refund went while lock I's spend shows the secret")
			}
		}
		if !open && (closed.Outcome == OutcomeClean || closed.Outcome == OutcomeComplete) && (len(newI)+len(newR) != 0 || err != nil || state != State("closed-"+closed.Outcome)) {
			bad = append(bad, "3: a swap closed clean or complete took a step")
		}
		if !open && (len(newI) != 0 || slices.Contains(newR, "fund")) {
			bad = append(bad, "3: a closed swap sent more than a refund")
		}
		if open && secret && funded && pass == 0 && rd.failI == "" && rd.outI && rd.a == unspent && i.spends[outpoint(a)].Secret == nil {
			bad = append(bad, "4: lock I stands unspent and was not claimed")
		}
		if i.calls["signed:claim"]+r.calls["secret"]+r.calls["signed:claim"] != 0 || len(newI) != 0 && !secret && !claimShown && rd.l < claimWaits {
			bad = append(bad, "5: the secret went to another call than a public claim of lock I")
		}
		for _, e := range append(slices.Clone(newI), newR...) {
			if !slices.Contains([]string{"fund", "refund", "claim-public", "raise"}, e) || (e == "raise" || e == "claim-public") != slices.Contains(newI, e) {
				bad = append(bad, "5: "+e+" was sent on the wrong chain")
			}
		}
		if pass == 0 && rd.failI == "" && rd.failR == "" {
			learns := rd.outR && rd.l >= claimWaits || claimShown && funded
			if funded && (open || closed.Outcome == OutcomeRefunded) && !secret && !learns && rd.outR && rd.l == unspent && rd.tipR == 2 && !slices.Contains(newR, "refund") {
				bad = append(bad, "7: lock R stands past its height and was not taken back")
			}
			if open && !funded && !secret && rd.outI && !rd.shallowI && rd.a == unspent && rd.tipR == 0 && !rd.outR && !rd.pooled && !slices.Contains(newR, "fund") {
				bad = append(bad, "7: lock I passes every check and no funding went")
			}
		}
	}
	return bad, trace
}

// TestTheWalkOfTheRespondersMachine steps every record under every reading,
// with Litecoin, Soqucoin and Bitcoin as the chain of lock I.
func TestTheWalkOfTheRespondersMachine(t *testing.T) {
	for _, pair := range [][2]lockpair.Chain{soqForLitecoin, {lockpair.Litecoin, lockpair.Soqucoin}, {lockpair.Bitcoin, lockpair.Soqucoin}} {
		t.Run(string(pair[0])+" for "+string(pair[1]), func(t *testing.T) {
			w, readings := newResponderWalk(t, pair), rreadings()
			broken := map[string][]string{}
			for _, shape := range rshapes {
				for n := 0; n < len(readings); n += walkEvery {
					for _, rule := range w.cell(t, shape, readings[n]) {
						broken[rule] = append(broken[rule], fmt.Sprintf("%q, %+v", shape, readings[n]))
					}
				}
			}
			rules := make([]string, 0, len(broken))
			for rule := range broken {
				rules = append(rules, rule)
			}
			sort.Strings(rules)
			for _, rule := range rules {
				t.Errorf("%d of %d cells broke rule %s\n\tfirst: %s\n\tlast:  %s", len(broken[rule]), len(rshapes)*len(readings), rule, broken[rule][0], broken[rule][len(broken[rule])-1])
			}
		})
	}
}

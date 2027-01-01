// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// The copies of the sample records: two claims signed ahead and a refund
// signed ahead, with the refund's identifier.
var (
	rawAhead  = hex.EncodeToString(fill(0x71, 90))
	rawAhead2 = hex.EncodeToString(fill(0x72, 90))
	rawBack   = hex.EncodeToString(fill(0x73, 90))
	txBack    = strings.Repeat("d6", 32)
)

// claimAhead is a claim of an output signed ahead, and refundAhead a refund.
func claimAhead(lock Which, at Found, raw string) Entry {
	return Entry{Kind: EntryClaimAhead, Lock: lock, TxID: at.TxID, Index: at.Index, Raw: raw}
}

func refundAhead(lock Which, at Found, txid, raw string) Entry {
	return Entry{Kind: EntryRefundAhead, Lock: lock, TxID: txid, Spends: at.TxID, Index: at.Index, Raw: raw}
}

// keep writes entries into a record as a wallet does between two passes.
func keep(t testing.TB, s *Store, id ID, entries ...Entry) {
	t.Helper()
	r, err := s.Get(id)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	r.Entries = append(r.Entries, entries...)
	if err := s.Put(r); err != nil {
		t.Fatalf("Put: %v", err)
	}
}

// machineMade returns the entries of a record that are no copy signed ahead.
func machineMade(entries []Entry) []Entry {
	return slices.DeleteFunc(slices.Clone(entries), func(e Entry) bool {
		return e.Kind == EntryClaimAhead || e.Kind == EntryRefundAhead
	})
}

// copied returns a responder's record with lock I noted and lock R funded, two
// claims of lock I signed ahead and a refund of lock R signed ahead.
func copied(t testing.TB) *Record {
	t.Helper()
	r := sampleRecord(t, Responder)
	r.Entries = []Entry{
		{Kind: EntryLockSeen, Lock: LockI, Time: 1, TxID: txFunding, Value: 25_000_000_000, Height: 1_010, Block: block, Raw: rawPublic},
		{Kind: EntryClaimAhead, Lock: LockI, Time: 2, TxID: txFunding, Raw: rawAhead},
		{Kind: EntryClaimAhead, Lock: LockI, Time: 2, TxID: txFunding, Raw: rawAhead2},
		{Kind: EntryFundIntent, Lock: LockR, Time: 3},
		{Kind: EntryFunded, Lock: LockR, Time: 4, TxID: txLockR, Index: 1, Raw: rawPublic},
		{Kind: EntryRefundAhead, Lock: LockR, Time: 5, TxID: txBack, Spends: txLockR, Index: 1, Raw: rawBack},
	}
	return r
}

// The attack on a party that signed ahead is on its own refund. A copy that a
// machine read as a claim of the other lock would hold the refund of the
// party's lock for good: the copy is with a helper, nothing of it is sent, and
// the party's coin stays in its lock past the height. Each machine is stepped
// to its lock height with copies in the record and without, and sends the same
// refund, in the same state, with the same count of every call and the same
// entries.
func TestTheRefundAtTheLockHeightGoesWithCopiesInTheRecord(t *testing.T) {
	var plain string
	for _, ahead := range []bool{false, true} {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		lockI, lockR := b.locked()
		if ahead {
			keep(t, b.m.Store, b.id, claimAhead(LockI, lockI, rawAhead), claimAhead(LockI, lockI, rawAhead2),
				refundAhead(LockR, lockR, txBack, rawBack))
		}
		b.r.tip = b.terms.Responder.LockHeight
		b.want(StateRefunding)
		if !slices.Equal(b.r.events, []string{"fund", "refund"}) || len(b.i.events) != 0 || len(b.r.misused) != 0 {
			t.Fatalf("copies %v: at lock R's height chain R was sent %v and chain I %v (%v)", ahead, b.r.events, b.i.events, b.r.misused)
		}
		got := fmt.Sprint(b.i.calls, b.r.calls, b.i.reads, b.r.reads, b.r.sent, machineMade(b.rec().Entries))
		if !ahead {
			plain = got
		} else if got != plain {
			t.Fatalf("the responder's pass differs with copies in the record:\n%s\n%s", got, plain)
		}
	}
	for _, ahead := range []bool{false, true} {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		lockI := b.locked()
		if ahead {
			keep(t, b.m.Store, b.id, refundAhead(LockI, lockI, txBack, rawBack), refundAhead(LockI, lockI, txRefund, rawAhead))
		}
		b.i.tip = b.terms.Initiator.LockHeight
		b.want(StateRefunding)
		if !slices.Equal(b.i.events, []string{"fund", "refund"}) || len(b.r.events) != 0 || len(b.i.misused) != 0 || b.secrets() != 0 {
			t.Fatalf("copies %v: at lock I's height chain I was sent %v and chain R %v (%v)", ahead, b.i.events, b.r.events, b.i.misused)
		}
		got := fmt.Sprint(b.i.calls, b.r.calls, b.i.reads, b.r.reads, b.i.sent, machineMade(b.rec().Entries))
		if !ahead {
			plain = got
		} else if got != plain {
			t.Fatalf("the initiator's pass differs with copies in the record:\n%s\n%s", got, plain)
		}
	}
}

// A copy holds no key, and an initiator's holds no secret: the store reads the
// bytes of both kinds as it reads every transaction the party signed.
func TestACopyHoldsNoKeyAndNoSecretOfAnInitiator(t *testing.T) {
	secret, key := hex.EncodeToString(fill(0x21, 32)), hex.EncodeToString(fill(0x05, 32))
	for name, raw := range map[string]string{"the secret": "0200" + secret + "ac", "the key": key, "a claim's own bytes": rawClaim} {
		r := claimed(t)
		r.Entries = append(r.Entries, Entry{Kind: EntryRefundAhead, Lock: LockI, TxID: txBack, Spends: txFunding, Raw: raw})
		if err := newStore(t).Create(r); !errors.Is(err, ErrRecord) {
			t.Fatalf("%s in an initiator's refund signed ahead: %v, want ErrRecord", name, err)
		}
	}
	for name, at := range map[string]int{"a claim": 1, "a refund": 5} {
		r := copied(t)
		r.Entries[at].Raw = key
		if err := newStore(t).Create(r); !errors.Is(err, ErrRecord) {
			t.Fatalf("the key in %s signed ahead: %v, want ErrRecord", name, err)
		}
	}

	// The attack on a responder. The initiator draws the secret after it holds
	// the request, which names the responder's claim key hash: 32 bytes on
	// Soqucoin. Drawn as that hash, the secret stands in the contract, and the
	// contract stands in the responder's own copies. A store that searched a
	// responder's copies for the secret would take them, and then refuse every
	// write from the moment the responder read the secret: it could record
	// neither the secret nor its claim, and the initiator would take both coins.
	//
	// The second claim copy is a finished claim, kept as a copy by mistake, in
	// the very bytes the machine signs later. The record takes that claim too.
	s := newStore(t)
	r := copied(t)
	r.Entries[1].Raw, r.Entries[2].Raw, r.Entries[5].Raw = "0200"+secret+"ac", rawClaim, "0100"+secret+"ffffffff"
	create(t, s, r)
	shown := [32]byte(fill(0x21, 32))
	r.Secret, r.Claims = &shown, map[string]string{txClaim: rawClaim}
	r.Entries = append(r.Entries, Entry{Kind: EntrySecretSeen, Lock: LockR, Time: 6, TxID: txRefund},
		Entry{Kind: EntryClaimIntent, Lock: LockI, Time: 7, TxID: txFunding}, Entry{Kind: EntryClaim, Lock: LockI, Time: 8, TxID: txClaim})
	if err := s.Put(r); err != nil {
		t.Fatalf("a responder whose copies hold the bytes of the secret, or of its claim, cannot write its claim: %v", err)
	}

	// A copy is there to read, and its bytes are in no sealed value.
	data, err := os.ReadFile(s.path(r.ID))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(rawBack[:0]+"0100"+secret)) || !bytes.Contains(data, []byte(`"claim-ahead"`)) || !bytes.Contains(data, []byte(`"refund-ahead"`)) {
		t.Fatal("the file does not show a copy signed ahead")
	}
}

// A copy that another finished and sent is mined under an identifier the
// record holds in no entry: on three chains a claim's identifier changes with
// the secret. Each machine reads a spend of the other party's lock by the
// claim branch as its own claim, signs nothing beside it and closes complete.
func TestAClaimInNoEntryClosesTheSwapComplete(t *testing.T) {
	for name, onR := range map[string]bool{"lock R shows the secret": true, "lock I alone shows it": false} {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		lockI, lockR := b.locked()
		keep(t, b.m.Store, b.id, claimAhead(LockI, lockI, rawAhead), refundAhead(LockR, lockR, txBack, rawBack))
		if onR {
			b.spend(b.r, lockR, txRefund, b.r.tip, true)
		}
		b.spend(b.i, lockI, txClaim, b.i.tip, true)
		b.want(StateClaimed)
		b.want(StateClaimed)
		b.i.mine(b.i.depth - 1)
		b.want(ClosedComplete)
		if signed := b.i.calls["signed:claim-public"] + b.i.calls["signed:raise"] + b.r.calls["signed:refund"]; signed != 0 || len(b.i.raised)+len(b.i.sent) != 0 {
			t.Fatalf("%s: %d transactions were signed beside the mined claim, chain I was handed %v and %v", name, signed, b.i.raised, b.i.sent)
		}
		if kinds := b.kinds(); !slices.Equal(kinds[len(kinds)-2:], []string{EntrySecretSeen, EntryClosed}) || b.rec().last(LockI, EntryClaim) != nil {
			t.Fatalf("%s: the record ends %v", name, kinds)
		}
	}

	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	lockI := b.locked()
	lockR := b.lockR(b.offer.Wants.Amount, b.r.depth)
	keep(t, b.m.Store, b.id, refundAhead(LockI, lockI, txBack, rawBack))
	b.r.spends[outpoint(lockR)] = Spent{TxID: txClaim, Secret: b.rec().Secret, Height: b.r.tip, Block: blockHash(b.r.tip)}
	b.want(StateClaimed)
	b.r.mine(b.r.depth - 1)
	b.want(ClosedComplete)
	if b.secrets() != 0 || len(b.r.events)+len(b.r.sent)+len(b.r.raised) != 0 || !slices.Equal(b.i.events, []string{"fund"}) {
		t.Fatalf("the initiator was sent %v and %v beside the mined claim, %d calls held the secret", b.i.events, b.r.events, b.secrets())
	}
}

// Several copies of one claim are all kept, in their order, and none takes
// the place of another: one a fee on Bitcoin, and on Soqucoin several under
// one identifier. A write that drops or changes one is refused, and so is the
// copy past the limit, which leaves the record as it was.
func TestSeveralCopiesOfOneClaimAreAllKept(t *testing.T) {
	s := newStore(t)
	r := create(t, s, copied(t))
	at := Found{TxID: txFunding}
	for n := 2; n < MaxAhead; n++ {
		keep(t, s, r.ID, claimAhead(LockI, at, hex.EncodeToString(fill(byte(0x40+n), 90))))
	}
	held, err := s.Get(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	claims, refunds := held.Ahead(EntryClaimAhead), held.Ahead(EntryRefundAhead)
	if len(claims) != MaxAhead || claims[0].Raw != rawAhead || claims[1].Raw != rawAhead2 || claims[MaxAhead-1].Raw != hex.EncodeToString(fill(0x40+MaxAhead-1, 90)) {
		t.Fatalf("the record gives %d claims signed ahead, or not in the order written", len(claims))
	}
	if len(refunds) != 1 || refunds[0].Raw != rawBack || refunds[0].Spends != txLockR || refunds[0].Index != 1 {
		t.Fatalf("the record gives the refunds signed ahead %+v", refunds)
	}
	if other := held.Ahead(EntryFunded); other != nil {
		t.Fatalf("Ahead gives entries of a kind that is no copy: %+v", other)
	}
	for name, change := range map[string]func(r *Record){
		"drops a copy":          func(r *Record) { r.Entries = slices.Delete(r.Entries, 2, 3) },
		"changes a copy":        func(r *Record) { r.Entries[2].Raw = rawBack },
		"adds the 25th claim":   func(r *Record) { r.Entries = append(r.Entries, claimAhead(LockI, at, rawBack)) },
		"puts one in its place": func(r *Record) { r.Entries[1], r.Entries[2] = r.Entries[2], r.Entries[1] },
	} {
		next, err := s.Get(r.ID)
		if err != nil {
			t.Fatal(err)
		}
		change(next)
		if err := s.Put(next); !errors.Is(err, ErrRecord) {
			t.Fatalf("a write that %s: %v, want ErrRecord", name, err)
		}
	}
	for n := 1; n < MaxAhead; n++ {
		keep(t, s, r.ID, refundAhead(LockR, Found{TxID: txLockR, Index: 1}, txBack, hex.EncodeToString(fill(byte(0x30+n), 90))))
	}
	full, err := s.Get(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	full.Entries = append(full.Entries, refundAhead(LockR, Found{TxID: txLockR, Index: 1}, txBack, rawBack))
	if err := s.Put(full); !errors.Is(err, ErrRecord) {
		t.Fatalf("the 25th refund signed ahead: %v, want ErrRecord", err)
	}
	// The record at the limit still takes what a machine writes.
	keep(t, s, r.ID, Entry{Kind: EntryRefund, Lock: LockR, TxID: txRefund, Spends: txLockR, Index: 1, Raw: rawPublic})
}

// Copies at both limits leave the file to the machines: 24 of each kind, each
// of the longest transaction a copy holds, take less than an eighth of what a
// file may hold, and the record still takes a refund. A copy one byte longer
// is refused.
func TestCopiesAtTheirLimitsLeaveTheFileToTheMachines(t *testing.T) {
	// One byte over and over: a run that counts up would hold the key.
	long := func(b byte, over int) string {
		return strings.Repeat(hex.EncodeToString([]byte{b}), MaxAheadBytes+over)
	}
	s := newStore(t)
	r := copied(t)
	r.Entries[1].Raw, r.Entries[2].Raw, r.Entries[5].Raw = long(0x41, 0), long(0x42, 0), long(0x43, 0)
	for n := 2; n < MaxAhead; n++ {
		r.Entries = append(r.Entries, claimAhead(LockI, Found{TxID: txFunding}, long(byte(0x50+n), 0)))
	}
	for n := 1; n < MaxAhead; n++ {
		r.Entries = append(r.Entries, refundAhead(LockR, Found{TxID: txLockR, Index: 1}, txBack, long(byte(0x70+n), 0)))
	}
	create(t, s, r)
	info, err := os.Stat(s.path(r.ID))
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Size() >= maxRecordBytes/8 {
		t.Fatalf("the file of a record with every copy at its limit is %d bytes of %d", info.Size(), maxRecordBytes)
	}
	keep(t, s, r.ID, Entry{Kind: EntryRefund, Lock: LockR, TxID: txRefund, Spends: txLockR, Index: 1, Raw: rawPublic})
	for name, at := range map[string]int{"a claim": 1, "a refund": 5} {
		over := copied(t)
		over.Entries[at].Raw = long(0x41, 1)
		if err := newStore(t).Create(over); !errors.Is(err, ErrRecord) {
			t.Fatalf("%s signed ahead of %d bytes: %v, want ErrRecord", name, MaxAheadBytes+1, err)
		}
		// A copy names no block: that field has no length of its own.
		named := copied(t)
		named.Entries[at].Block = block
		if err := newStore(t).Create(named); !errors.Is(err, ErrRecord) {
			t.Fatalf("%s signed ahead that names a block: %v, want ErrRecord", name, err)
		}
	}
}

// TestACopyThatDoesNotFitIsRefused: a copy follows what it spends, names it,
// and counts as nothing but a copy.
func TestACopyThatDoesNotFitIsRefused(t *testing.T) {
	type change func(r *Record)
	entry := func(i int, f func(e *Entry)) change { return func(r *Record) { f(&r.Entries[i]) } }
	move := func(from, to int) change {
		return func(r *Record) {
			e := r.Entries[from]
			r.Entries = slices.Insert(slices.Delete(r.Entries, from, from+1), to, e)
		}
	}
	add := func(e ...Entry) change { return func(r *Record) { r.Entries = append(r.Entries, e...) } }
	secret := [32]byte(fill(0x21, 32))
	for name, change := range map[string]change{
		"a claim copy before its lock is noted": move(1, 0),
		"a claim copy of another output":        entry(1, func(e *Entry) { e.Index = 1 }),
		"a claim copy of the party's own lock":  entry(1, func(e *Entry) { e.Lock = LockR }),
		"a claim copy with no bytes":            entry(1, func(e *Entry) { e.Raw = "" }),
		"a claim copy that names no output":     entry(1, func(e *Entry) { e.TxID = "" }),
		"a claim copy that names a spend":       entry(1, func(e *Entry) { e.Spends = txFunding }),
		"a refund copy before the funding":      move(5, 4),
		"a refund copy before any funding":      func(r *Record) { r.Entries = []Entry{r.Entries[5]} },
		"a refund copy of the other's lock":     entry(5, func(e *Entry) { e.Lock = LockI }),
		"a refund copy that names no output":    entry(5, func(e *Entry) { e.Spends = "" }),
		"a refund copy with no bytes":           entry(5, func(e *Entry) { e.Raw = "" }),
		"a refund copy with no identifier":      entry(5, func(e *Entry) { e.TxID = "" }),
		// A copy is no intent, no signed claim and no sealed claim.
		"a signed claim after a copy and no intent": func(r *Record) {
			r.Secret, r.Claims = &secret, map[string]string{txClaim: rawClaim}
			r.Entries = append(r.Entries, Entry{Kind: EntrySecretSeen, Lock: LockR, TxID: txRefund}, Entry{Kind: EntryClaim, Lock: LockI, TxID: txClaim})
		},
		"a raise of a copy":                   add(Entry{Kind: EntryRaise, Lock: LockI, TxID: txRefund, Spends: txFunding, Raw: rawPublic}),
		"a raise of a refund copy":            add(Entry{Kind: EntryRaise, Lock: LockI, TxID: txRefund, Spends: txBack, Raw: rawPublic}),
		"a sealed claim that a copy names":    func(r *Record) { r.Claims = map[string]string{txFunding: rawClaim} },
		"a sealed claim beside a refund copy": func(r *Record) { r.Claims = map[string]string{txBack: rawClaim} },
	} {
		t.Run(name, func(t *testing.T) {
			r := copied(t)
			change(r)
			if err := newStore(t).Create(r); !errors.Is(err, ErrRecord) {
				t.Fatalf("Create: %v, want ErrRecord", err)
			}
		})
	}
	// An initiator holds the secret: a copy of its claim serves only someone
	// it gave the secret to. Its refund signed ahead is taken.
	ini := claimed(t)
	ini.Entries = append(ini.Entries, Entry{Kind: EntryClaimAhead, Lock: LockR, TxID: txLockR, Index: 1, Raw: rawAhead})
	if err := newStore(t).Create(ini); !errors.Is(err, ErrRecord) {
		t.Fatalf("an initiator's claim signed ahead: %v, want ErrRecord", err)
	}
	ini = claimed(t)
	ini.Entries = append(ini.Entries, Entry{Kind: EntryRefundAhead, Lock: LockI, TxID: txBack, Spends: txFunding, Raw: rawBack})
	create(t, newStore(t), ini)

	// Taken: the record as it stands, a refund copy of an output under another
	// identifier than the funding's (Dogecoin), and a copy signed after the
	// secret was read, at another fee.
	s := newStore(t)
	r := create(t, s, copied(t))
	r.Secret = &secret
	r.Entries = append(r.Entries, Entry{Kind: EntryRefundAhead, Lock: LockR, TxID: txRefund, Spends: txClaim, Raw: rawAhead},
		Entry{Kind: EntrySecretSeen, Lock: LockR, TxID: txRefund}, Entry{Kind: EntryClaimAhead, Lock: LockI, TxID: txFunding, Raw: rawBack},
		Entry{Kind: EntryClosed, Outcome: OutcomeComplete}, Entry{Kind: EntryClaimAhead, Lock: LockI, TxID: txFunding, Raw: rawPublic})
	if err := s.Put(r); err != nil {
		t.Fatalf("a record with copies that fit: %v", err)
	}
	if again, err := s.Get(r.ID); err != nil || !sameRecord(again, r) {
		t.Fatalf("the record with copies is not read back as written: %v", err)
	}
}

// A copy written after a signed claim, and after a raise of it, is no claim
// and no raise. The raise still names the transaction the node holds, goes
// once a block, and the claim with its raises goes again in its order.
func TestACopyWrittenAfterAClaimChangesNoRaise(t *testing.T) {
	for _, chain := range []lockpair.Chain{lockpair.Litecoin, lockpair.Soqucoin} {
		other := map[lockpair.Chain]lockpair.Chain{lockpair.Litecoin: lockpair.Soqucoin, lockpair.Soqucoin: lockpair.Litecoin}[chain]
		var plain string
		for _, ahead := range []bool{false, true} {
			b, lockI, lockR := atTheClaim(t, [2]lockpair.Chain{chain, other})
			copies := func(raw string) {
				if ahead {
					keep(t, b.m.Store, b.id, claimAhead(LockI, lockI, raw), refundAhead(LockR, lockR, txBack, rawBack))
				}
			}
			b.i.stuck = true
			b.want(StateClaimed)
			copies(rawAhead) // after the claim
			b.i.mine(1)
			b.want(StateClaimed) // the first raise
			copies(rawAhead2)    // after the raise, in its block
			b.want(StateClaimed)
			b.i.mine(1)
			b.want(StateClaimed) // the second raise
			b.i.evict(lockI)     // the node lost the claim and its raises
			clear(b.i.held)
			b.want(StateClaiming) // the recorded claim goes again
			b.i.mine(1)
			b.want(StateClaimed) // its raises go again in order, then the third
			if len(b.i.raised) != 3 || b.i.calls["signed:raise"] != 3 {
				t.Fatalf("%s, copies %v: %d raises were asked for in three blocks and %d signed", chain, ahead, len(b.i.raised), b.i.calls["signed:raise"])
			}
			// Each run drew a secret of its own, and a claim's bytes hold it.
			got := fmt.Sprint(b.i.raised, b.i.sent, b.i.events, b.r.events, b.i.calls, b.r.calls, b.i.reads, b.r.reads, machineMade(b.rec().Entries))
			got = strings.ReplaceAll(got, hex.EncodeToString(b.secret[:]), "the secret")
			if !ahead {
				plain = got
			} else if got != plain {
				t.Fatalf("%s: the passes differ with copies in the record:\n%s\n%s", chain, got, plain)
			}
		}
	}
}

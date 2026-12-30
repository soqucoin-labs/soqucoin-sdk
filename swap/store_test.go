// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
)

const (
	testPassphrase = "a passphrase of the record tests"
	// The regtest genesis hash of Bitcoin Core.
	bitcoinRegtest = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
)

// The transactions of the sample records. No test reads them as
// transactions; each is long enough that it is found in a file only where it
// was written.
var (
	txFunding = strings.Repeat("a1", 32)
	txLockR   = strings.Repeat("b2", 32)
	txClaim   = strings.Repeat("c3", 32)
	txRefund  = strings.Repeat("d4", 32)
	rawPublic = strings.Repeat("f1f2f3", 40)
	rawClaim  = hex.EncodeToString(fill(0x80, 120))
	block     = strings.Repeat("e5", 32)
)

// sampleRecord returns a record of the sample terms with no entry: the
// initiator gives Soqucoin for Litecoin, so each party's key of the other
// chain is its key on lock R, the initiator's to claim and the responder's to
// refund.
func sampleRecord(t testing.TB, role Role) *Record {
	t.Helper()
	secret := [32]byte(fill(0x21, 32))
	key, err := otherchain.NewKey(fill(0x05, 32))
	if err != nil {
		t.Fatal(err)
	}
	kh := key.KeyHash()
	terms := sampleTerms()
	terms.Hash = sha256.Sum256(secret[:])
	r := &Record{Role: role, OfferID: ID(fill(0x61, 32)), Key: fill(0x05, 32),
		TipI: Tip{Height: 1_000, Hash: block}, TipR: Tip{Height: 300, Hash: block}}
	if role == Initiator {
		terms.Responder.ClaimKeyHash = kh[:]
		r.Secret = &secret
	} else {
		terms.Responder.RefundKeyHash = kh[:]
	}
	r.Terms = terms
	if r.ID, err = terms.ID(); err != nil {
		t.Fatal(err)
	}
	return r
}

// claimed returns an initiator's record up to its signed claim of lock R.
func claimed(t testing.TB) *Record {
	t.Helper()
	r := sampleRecord(t, Initiator)
	r.Entries = []Entry{
		{Kind: EntryFundIntent, Lock: LockI, Time: 1},
		{Kind: EntryFunded, Lock: LockI, Time: 2, TxID: txFunding, Raw: rawPublic},
		{Kind: EntryLockSeen, Lock: LockR, Time: 3, TxID: txLockR, Index: 1, Value: 50_000_000, Height: 310, Block: block, Raw: rawPublic},
		{Kind: EntryClaimIntent, Lock: LockR, Time: 4, TxID: txLockR, Index: 1},
		{Kind: EntryClaim, Lock: LockR, Time: 5, TxID: txClaim},
	}
	r.Claims = map[string]string{txClaim: rawClaim}
	return r
}

// responded returns a responder's record up to its claim of lock I with the
// secret a spend of lock R showed.
func responded(t testing.TB) *Record {
	t.Helper()
	r := sampleRecord(t, Responder)
	secret := [32]byte(fill(0x21, 32))
	r.Secret = &secret
	r.Entries = []Entry{
		{Kind: EntryLockSeen, Lock: LockI, Time: 1, TxID: txFunding, Value: 25_000_000_000, Height: 1_010, Block: block, Raw: rawPublic},
		{Kind: EntryFundIntent, Lock: LockR, Time: 2},
		{Kind: EntryFunded, Lock: LockR, Time: 3, TxID: txLockR, Index: 1, Raw: rawPublic},
		{Kind: EntrySecretSeen, Lock: LockR, Time: 4, TxID: txRefund, Height: 320, Block: block},
		{Kind: EntryClaimIntent, Lock: LockI, Time: 5, TxID: txFunding},
		{Kind: EntryClaim, Lock: LockI, Time: 6, TxID: txClaim},
		{Kind: EntryClosed, Time: 7, Outcome: OutcomeComplete, TxID: "", Height: 1_050, Block: block},
	}
	r.Claims = map[string]string{txClaim: rawClaim}
	return r
}

func newStore(t testing.TB) *Store {
	t.Helper()
	s, err := OpenStore(filepath.Join(t.TempDir(), "swaps"), testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func create(t testing.TB, s *Store, r *Record) *Record {
	t.Helper()
	if err := s.Create(r); err != nil {
		t.Fatalf("Create: %v", err)
	}
	return r
}

// fastStretch puts a hash in the place of Argon2id for one test and returns
// the count of keys derived. Two tests use it: one derives a key for every
// changed salt, the other must never run the parameters it sends.
func fastStretch(t *testing.T) *int {
	slow, calls := stretch, new(int)
	stretch = func(pass, salt []byte, k kdf) []byte {
		*calls++
		sum := sha256.Sum256(fmt.Append(pass, salt, k))
		return sum[:]
	}
	t.Cleanup(func() { stretch = slow })
	return calls
}

// sameRecord reports whether two records hold the same swap, entry for entry and
// sealed value for sealed value.
func sameRecord(a, b *Record) bool {
	x, y := *a, *b
	x.read, y.read = 0, 0
	return reflect.DeepEqual(x, y)
}

// TestAChangedRecordIsRefused is the attack on a record: someone who can
// write the file and does not hold the passphrase changes it, so that the
// machine audits a lower amount as the agreed one, or takes a secret that a
// claim may have shown for a private one. Every bit of the file is turned in
// its place and every shorter file is tried. Each is refused, or reads as the
// record that was written: no changed value is ever accepted.
func TestAChangedRecordIsRefused(t *testing.T) {
	// A change to the salt or to the parameters asks for a new key. The
	// binding under test does not rest on how the key is stretched.
	fastStretch(t)
	s := newStore(t)
	r := create(t, s, claimed(t))
	data, err := os.ReadFile(s.path(r.ID))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.open(r.ID, data); err != nil || !sameRecord(got, r) {
		t.Fatalf("the file as written: %v, %v", got, err)
	}

	refused := 0
	for i := range data {
		for bit := range 8 {
			changed := bytes.Clone(data)
			changed[i] ^= 1 << bit
			got, err := s.open(r.ID, changed)
			switch {
			case errors.Is(err, ErrRecord):
				refused++
			case err != nil:
				t.Fatalf("byte %d, bit %d: %v, want ErrRecord", i, bit, err)
			case !sameRecord(got, r):
				t.Fatalf("byte %d, bit %d: a changed record was accepted: %v", i, bit, got)
			}
		}
	}
	// A letter of a key in the other case and the last digit of a base64
	// string read as the value written. Everything else is a refusal.
	if total := len(data) * 8; refused < total*9/10 {
		t.Fatalf("%d of %d changes were refused", refused, total)
	}
	for n := range len(data) {
		if got, err := s.open(r.ID, data[:n]); !errors.Is(err, ErrRecord) {
			t.Fatalf("a file cut to %d of %d bytes: %v, %v", n, len(data), got, err)
		}
	}
	if _, err := s.open(r.ID, append(bytes.Clone(data), data...)); !errors.Is(err, ErrRecord) {
		t.Fatalf("a file with a second record after the first: %v", err)
	}

	// The attack by name: a lower amount for the responder's lock, with the
	// identifier and the file's name made to fit the new terms.
	lower := r.Terms
	lower.Responder.Amount = 1
	lowerID, err := lower.ID()
	if err != nil {
		t.Fatal(err)
	}
	was, _ := r.Terms.Encode()
	now, _ := lower.Encode()
	forged := bytes.ReplaceAll(bytes.ReplaceAll(data, was, now), []byte(r.ID.String()), []byte(lowerID.String()))
	if bytes.Equal(forged, data) {
		t.Fatal("the file does not hold the terms and the identifier as written")
	}
	if err := os.WriteFile(s.path(lowerID), forged, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get(lowerID); !errors.Is(err, ErrRecord) {
		t.Fatalf("terms with a lower amount were read back: %v, %v", got, err)
	}
}

// One record's file under another's name is refused: the secret and the key
// of one swap do not drive another.
func TestARecordUnderAnotherNameIsRefused(t *testing.T) {
	s := newStore(t)
	a := create(t, s, claimed(t))
	other := sampleRecord(t, Initiator)
	other.Terms.Initiator.LockHeight++
	other.ID, _ = other.Terms.ID()
	data, err := os.ReadFile(s.path(a.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.path(other.ID), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get(other.ID); !errors.Is(err, ErrRecord) {
		t.Fatalf("Get: %v, %v, want ErrRecord", got, err)
	}
}

// A record only grows. Each case writes a copy that has lost or changed
// something the disk holds.
func TestARecordOnlyGrows(t *testing.T) {
	cases := map[string]func(r *Record){
		"an entry dropped": func(r *Record) { r.Entries = r.Entries[:len(r.Entries)-1]; r.Claims = nil },
		"an entry changed": func(r *Record) { r.Entries[1].Raw = rawPublic + "00" },
		"an entry put before": func(r *Record) {
			r.Entries = slices.Insert(r.Entries, 1, Entry{Kind: EntrySecretSeen, Lock: LockI, TxID: txRefund})
		},
		"a claim's bytes": func(r *Record) { r.Claims = map[string]string{txClaim: rawClaim + "00"} },
		"a tip":           func(r *Record) { r.TipR.Height++ },
		"the offer":       func(r *Record) { r.OfferID = ID{} },
		"an entry in its place": func(r *Record) {
			r.Entries[4] = Entry{Kind: EntrySecretSeen, Lock: LockI, TxID: txClaim}
			r.Claims = nil
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			r := create(t, s, claimed(t))
			grown, err := s.Get(r.ID)
			if err != nil {
				t.Fatal(err)
			}
			change(grown)
			// A further entry, so the copy is no shorter than the disk's
			// where the case did not cut it.
			grown.Entries = append(grown.Entries, Entry{Kind: EntrySecretSeen, Lock: LockR, TxID: txRefund})
			if name == "an entry dropped" {
				grown.Entries = grown.Entries[:len(grown.Entries)-1]
			}
			if err := s.Put(grown); !errors.Is(err, ErrRecord) && !errors.Is(err, ErrMoved) {
				t.Fatalf("Put: %v, want a refusal", err)
			}
			if got, err := s.Get(r.ID); err != nil || !sameRecord(got, r) {
				t.Fatalf("the disk no longer holds the record: %v, %v", got, err)
			}
		})
	}

	// A responder's secret, once on disk, is not taken out and not changed.
	s := newStore(t)
	r := create(t, s, responded(t))
	for name, secret := range map[string]*[32]byte{"taken out": nil, "changed": new([32]byte)} {
		c, _ := s.Get(r.ID)
		c.Secret = secret
		if err := s.Put(c); !errors.Is(err, ErrRecord) {
			t.Fatalf("a secret %s: %v, want ErrRecord", name, err)
		}
	}

	// What grows is written, and the next write of the same copy as well.
	s = newStore(t)
	r = create(t, s, claimed(t))
	for i, e := range []Entry{{Kind: EntryRaise, Lock: LockR, TxID: txRefund, Spends: txClaim, Raw: rawPublic}, {Kind: EntryClosed, Outcome: OutcomeComplete, Height: 330, Block: block}} {
		r.Entries = append(r.Entries, e)
		if err := s.Put(r); err != nil {
			t.Fatalf("Put %d: %v", i, err)
		}
	}
	if got, err := s.Get(r.ID); err != nil || !sameRecord(got, r) || !got.Closed() {
		t.Fatalf("the grown record: %v, %v", got, err)
	}
}

// Two programs hold one record and both are about to fund. The second write
// is refused, so the second program reads the first one's intent and does not
// fund.
func TestTwoWritersOfOneRecord(t *testing.T) {
	s := newStore(t)
	r := create(t, s, sampleRecord(t, Initiator))
	a, _ := s.Get(r.ID)
	b, _ := s.Get(r.ID)
	intent := Entry{Kind: EntryFundIntent, Lock: LockI, Time: 9}
	a.Entries = append(a.Entries, intent)
	b.Entries = append(b.Entries, intent)
	if err := s.Put(a); err != nil {
		t.Fatalf("the first writer: %v", err)
	}
	if err := s.Put(b); !errors.Is(err, ErrMoved) {
		t.Fatalf("the second writer: %v, want ErrMoved", err)
	}
	// A copy that was never read is refused the same way.
	fresh := sampleRecord(t, Initiator)
	fresh.Entries = []Entry{intent, {Kind: EntryFunded, Lock: LockI, TxID: txFunding, Raw: rawPublic}}
	if err := s.Put(fresh); !errors.Is(err, ErrMoved) {
		t.Fatalf("a copy never read: %v, want ErrMoved", err)
	}
	if got, _ := s.Get(r.ID); len(got.Entries) != 1 {
		t.Fatalf("the disk holds %d entries, want the first writer's one", len(got.Entries))
	}
}

// A write that fails leaves the old record, and the copy can be written
// again.
func TestAWriteThatFails(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs a directory the process cannot write")
	}
	s := newStore(t)
	r := create(t, s, sampleRecord(t, Initiator))
	r.Entries = append(r.Entries, Entry{Kind: EntryFundIntent, Lock: LockI})
	if err := os.Chmod(s.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	err := s.Put(r)
	if chmodErr := os.Chmod(s.dir, 0o700); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	if err == nil || errors.Is(err, ErrRecord) || errors.Is(err, ErrMoved) {
		t.Fatalf("Put into a directory that takes no file: %v", err)
	}
	if got, _ := s.Get(r.ID); len(got.Entries) != 0 {
		t.Fatal("the failed write is on disk")
	}
	if err := s.Put(r); err != nil {
		t.Fatalf("the same copy written again: %v", err)
	}
}

// TestARecordThatDoesNotFitIsRefused changes one thing in a record a machine
// writes. Each is refused on the write, and no refusal's text holds a sealed
// value.
func TestARecordThatDoesNotFitIsRefused(t *testing.T) {
	type change func(r *Record)
	entry := func(i int, f func(e *Entry)) change { return func(r *Record) { f(&r.Entries[i]) } }
	drop := func(i int) change { return func(r *Record) { r.Entries = slices.Delete(r.Entries, i, i+1) } }
	add := func(e Entry) change { return func(r *Record) { r.Entries = append(r.Entries, e) } }
	initiator := map[string]change{
		"the identifier of other terms": func(r *Record) { r.ID[0] ^= 1 },
		"a role this version has not":   func(r *Record) { r.Role = "maker" },
		"another secret":                func(r *Record) { r.Secret = new([32]byte) },
		"no secret":                     func(r *Record) { r.Secret = nil },
		"another key":                   func(r *Record) { r.Key = fill(0x06, 32) },
		"no key":                        func(r *Record) { r.Key = nil },
		"neither chain is Soqucoin": func(r *Record) {
			r.Terms.Initiator.Side = Side{Chain: lockpair.Bitcoin, Network: bitcoinRegtest, Amount: 1}
			r.Terms.Initiator.ClaimKeyHash, r.Terms.Initiator.RefundKeyHash = fill(1, 20), fill(2, 20)
			r.ID, _ = r.Terms.ID()
		},
		"a kind this version has not":   entry(0, func(e *Entry) { e.Kind = "funding" }),
		"a funding of the other's lock": entry(1, func(e *Entry) { e.Lock = LockR }),
		"a lock that is neither":        entry(2, func(e *Entry) { e.Lock = 3 }),
		"a funding with no intent":      drop(0),
		"a funding with no bytes":       entry(1, func(e *Entry) { e.Raw = "" }),
		"a funding with no identifier":  entry(1, func(e *Entry) { e.TxID = "" }),
		"an identifier in capitals":     entry(1, func(e *Entry) { e.TxID = strings.ToUpper(e.TxID) }),
		"an identifier of 31 bytes":     entry(1, func(e *Entry) { e.TxID = e.TxID[2:] }),
		"bytes that are not hex":        entry(1, func(e *Entry) { e.Raw = "zz" }),
		"a block that is not hex":       entry(2, func(e *Entry) { e.Block = "tip" }),
		"a lock seen below the amount":  entry(2, func(e *Entry) { e.Value = 49_999_999 }),
		"a lock seen in no block":       entry(2, func(e *Entry) { e.Block = "" }),
		"a lock seen in half a hash":    entry(2, func(e *Entry) { e.Block = block[:32] }),
		"a lock seen at no height":      entry(2, func(e *Entry) { e.Height = 0 }),
		"a second intent to fund":       add(Entry{Kind: EntryFundIntent, Lock: LockI}),
		"a second funding":              add(Entry{Kind: EntryFunded, Lock: LockI, TxID: txRefund, Raw: rawPublic}),
		"a tip with no hash":            func(r *Record) { r.TipI.Hash = "" },
		"a tip below zero":              func(r *Record) { r.TipI.Height = -1 },
		"a tip of 2^32":                 func(r *Record) { r.TipR.Height = 1 << 32 },
		"an intent to fund after the close": func(r *Record) {
			r.Entries = []Entry{{Kind: EntryClosed, Outcome: OutcomeClean}, {Kind: EntryFundIntent, Lock: LockI}}
			r.Claims = nil
		},
		"a funding after the close": func(r *Record) {
			r.Entries = []Entry{{Kind: EntryFundIntent, Lock: LockI}, {Kind: EntryClosed, Outcome: OutcomeClean}, r.Entries[1]}
			r.Claims = nil
		},
		"a tip's hash in capitals": func(r *Record) { r.TipR.Hash = strings.ToUpper(block) },
		"a claim before the funding": func(r *Record) {
			r.Entries = slices.Concat(r.Entries[2:4], r.Entries[:2], r.Entries[4:])
		},
		"a lock seen with no bytes":        entry(2, func(e *Entry) { e.Raw = "" }),
		"the initiator's own lock as seen": entry(2, func(e *Entry) { e.Lock = LockI }),
		"an intent for an output not seen": entry(3, func(e *Entry) { e.Index = 0 }),
		"an intent with no lock seen":      drop(2),
		"a claim with no intent":           drop(3),
		"a claim with public bytes":        entry(4, func(e *Entry) { e.Raw = rawPublic }),
		"a claim with no sealed bytes":     func(r *Record) { r.Claims = nil },
		"sealed bytes that are not hex":    func(r *Record) { r.Claims[txClaim] = "zz" },
		"a sealed claim no entry names":    func(r *Record) { r.Claims[txRefund] = rawClaim },
		"an outcome on an open entry":      entry(0, func(e *Entry) { e.Outcome = OutcomeClean }),
		"a second output to claim": func(r *Record) {
			r.Entries = append(r.Entries, Entry{Kind: EntryLockSeen, Lock: LockR, TxID: txRefund, Value: 50_000_000, Height: 311, Block: block, Raw: rawPublic},
				Entry{Kind: EntryClaimIntent, Lock: LockR, TxID: txRefund})
		},
		"a refund of the other's lock":   add(Entry{Kind: EntryRefund, Lock: LockR, TxID: txRefund, Spends: txFunding, Raw: rawPublic}),
		"a refund that names no output":  add(Entry{Kind: EntryRefund, Lock: LockI, TxID: txRefund, Raw: rawPublic}),
		"a claim that spends an output":  entry(4, func(e *Entry) { e.Spends = "00" }),
		"a raise that names nothing":     add(Entry{Kind: EntryRaise, Lock: LockR, TxID: txRefund, Raw: rawPublic}),
		"a raise of the funding":         add(Entry{Kind: EntryRaise, Lock: LockR, TxID: txRefund, Spends: txFunding, Raw: rawPublic}),
		"a raise that names itself":      add(Entry{Kind: EntryRaise, Lock: LockR, TxID: txRefund, Spends: txRefund, Raw: rawPublic}),
		"a raise of the party's lock":    add(Entry{Kind: EntryRaise, Lock: LockI, TxID: txRefund, Spends: txClaim, Raw: rawPublic}),
		"a raise that is the claim":      add(Entry{Kind: EntryRaise, Lock: LockR, TxID: txClaim, Spends: txClaim, Raw: rawPublic}),
		"a withdrawal after the funding": add(Entry{Kind: EntryWithdrawn}),
		"a withdrawal that names a lock": func(r *Record) { r.Entries = []Entry{{Kind: EntryWithdrawn, Lock: LockI}}; r.Claims = nil },
		"a funding after a withdrawal": func(r *Record) {
			r.Entries = []Entry{{Kind: EntryWithdrawn}, {Kind: EntryFundIntent, Lock: LockI}}
			r.Claims = nil
		},
		"a refund with no funding": func(r *Record) {
			r.Entries = []Entry{{Kind: EntryFundIntent, Lock: LockI}, {Kind: EntryRefund, Lock: LockI, TxID: txRefund, Spends: txFunding, Raw: rawPublic}}
			r.Claims = nil
		},
		"a raise that is a raise before": func(r *Record) {
			r.Entries = append(r.Entries, Entry{Kind: EntryRaise, Lock: LockR, TxID: txRefund, Spends: txClaim, Raw: rawPublic},
				Entry{Kind: EntryRaise, Lock: LockR, TxID: txRefund, Spends: txRefund, Raw: rawPublic})
		},
		"closed with no outcome":         add(Entry{Kind: EntryClosed}),
		"closed with an outcome unknown": add(Entry{Kind: EntryClosed, Outcome: "won"}),
	}
	responder := map[string]change{
		"a funding before lock I was seen":         func(r *Record) { r.Secret, r.Entries, r.Claims = nil, r.Entries[1:3], nil },
		"a secret no entry saw":                    drop(3),
		"a claim intent before the secret is seen": func(r *Record) { r.Entries[3], r.Entries[4] = r.Entries[4], r.Entries[3] },
		"a claim intent with no secret":            func(r *Record) { r.Secret = nil; r.Entries = slices.Delete(r.Entries, 3, 4) },
		"a secret seen and none held":              func(r *Record) { r.Secret = nil; r.Entries, r.Claims = r.Entries[:4], nil },
		"the responder's own lock as the one seen": entry(0, func(e *Entry) { e.Lock = LockR }),
	}
	run := func(base func(testing.TB) *Record, cases map[string]change) {
		s := newStore(t)
		create(t, s, base(t))
		for name, change := range cases {
			t.Run(name, func(t *testing.T) {
				r := base(t)
				change(r)
				err := newStore(t).Create(r)
				if !errors.Is(err, ErrRecord) {
					t.Fatalf("Create: %v, want ErrRecord", err)
				}
				for _, hidden := range []string{hex.EncodeToString(fill(0x21, 32)), hex.EncodeToString(fill(0x05, 32)), rawClaim} {
					if strings.Contains(err.Error(), hidden) {
						t.Fatalf("the refusal holds a sealed value: %v", err)
					}
				}
			})
		}
	}
	run(claimed, initiator)
	run(responded, responder)

	// An initiator's record with no entry yet holds its secret all the same.
	bare := sampleRecord(t, Initiator)
	bare.Secret = nil
	if err := newStore(t).Create(bare); !errors.Is(err, ErrRecord) {
		t.Fatalf("an initiator's first record with no secret: %v, want ErrRecord", err)
	}
}

// TestNoPublicFieldHoldsTheSecret: a claim's bytes hold the secret. Written
// as a raise or a refund they would lie in the readable part of the file.
func TestNoPublicFieldHoldsTheSecret(t *testing.T) {
	secret, key := hex.EncodeToString(fill(0x21, 32)), hex.EncodeToString(fill(0x05, 32))
	for name, raw := range map[string]string{
		"the secret inside a transaction": "0200" + secret + "ac",
		"the key":                         key,
		"a claim's own bytes":             rawClaim,
	} {
		r := claimed(t)
		r.Entries = append(r.Entries, Entry{Kind: EntryRaise, Lock: LockR, TxID: txRefund, Spends: txClaim, Raw: raw})
		if err := newStore(t).Create(r); !errors.Is(err, ErrRecord) {
			t.Fatalf("%s in a readable field: %v, want ErrRecord", name, err)
		}
	}

	// The key in any other readable field the party fills is refused too.
	for name, change := range map[string]func(r *Record){
		"a tip's hash":           func(r *Record) { r.TipI.Hash = key },
		"the offer's identifier": func(r *Record) { r.OfferID = ID(fill(0x05, 32)) },
		"an entry's identifier":  func(r *Record) { r.Entries[1].TxID = key },
		"an entry's block":       func(r *Record) { r.Entries[2].Block = key },
	} {
		r := claimed(t)
		change(r)
		if err := newStore(t).Create(r); !errors.Is(err, ErrRecord) {
			t.Fatalf("the key as %s: %v, want ErrRecord", name, err)
		}
	}

	// The output a refund spends is a readable field the party fills as well.
	for name, hidden := range map[string]string{"the key": key, "the secret": secret} {
		r := claimed(t)
		r.Entries = append(r.Entries, Entry{Kind: EntryRefund, Lock: LockI, TxID: txRefund, Spends: hidden, Raw: rawPublic})
		if err := newStore(t).Create(r); !errors.Is(err, ErrRecord) {
			t.Fatalf("%s as the output a refund spends: %v, want ErrRecord", name, err)
		}
	}

	// The attack on a responder. The initiator chose the secret, and it can
	// put it in the funding of its own lock, or choose it from bytes the
	// responder will sign, such as the identifier of the coin the responder
	// funds with. The responder notes both before it knows the secret. Were
	// the record refused once it holds the secret, the responder could never
	// write its claim, and the initiator would take both coins.
	s := newStore(t)
	whole := responded(t)
	whole.Entries[0].Raw, whole.Entries[2].Raw = "0200"+secret+"ac", "0100"+secret+"ffffffff"
	early := *whole
	early.Secret, early.Claims, early.Entries = nil, nil, slices.Clone(whole.Entries[:3])
	create(t, s, &early)
	early.Secret, early.Claims, early.Entries = whole.Secret, whole.Claims, whole.Entries
	if err := s.Put(&early); err != nil {
		t.Fatalf("a responder whose noted bytes hold the secret cannot write: %v", err)
	}
	// The same on an initiator, whose claim made the secret public: a later
	// output of lock R with the secret in its bytes does not stop its writes.
	s = newStore(t)
	late := create(t, s, claimed(t))
	late.Entries = append(late.Entries, Entry{Kind: EntryLockSeen, Lock: LockR, TxID: txRefund, Value: 50_000_000,
		Height: 312, Block: block, Raw: "0200" + secret + "ac"})
	if err := s.Put(late); err != nil {
		t.Fatalf("an initiator that noted a lock holding its secret cannot write: %v", err)
	}
	// A responder's key and claim are its own, and stay out of what it signed.
	own := responded(t)
	own.Entries[2].Raw = key
	if err := newStore(t).Create(own); !errors.Is(err, ErrRecord) {
		t.Fatalf("a responder's key in a readable field: %v, want ErrRecord", err)
	}

	s = newStore(t)
	r := create(t, s, claimed(t))
	data, err := os.ReadFile(s.path(r.ID))
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{"secret": fill(0x21, 32), "key": fill(0x05, 32), "claim": fill(0x80, 120)} {
		for form, text := range map[string]string{"hex": hex.EncodeToString(raw), "base64": base64.StdEncoding.EncodeToString(raw), "bytes": string(raw)} {
			if bytes.Contains(data, []byte(text)) {
				t.Fatalf("the file holds the %s in %s", name, form)
			}
		}
	}
	// What is not sealed is there to read.
	for name, text := range map[string]string{"funding": rawPublic, "claim's identifier": txClaim, "role": `"initiator"`, "terms' hash": hex.EncodeToString(r.Terms.Hash[:])} {
		if !bytes.Contains(data, []byte(text)) {
			t.Fatalf("the file does not show the %s", name)
		}
	}
}

// A record under any verb, and as JSON, shows no sealed field.
func TestARecordPrintsNoSecret(t *testing.T) {
	r := claimed(t)
	want := fmt.Sprintf("swap %s (initiator, 5 entries)", r.ID)
	// The secret as a list of numbers, as hex and as a string, and the key
	// and the claim the same way.
	sealed := []string{"33 34 35", "0x21, 0x22", "21222324", "5 6 7", "0x5, 0x6", "05060708", "128 129", "80818283", string(fill(0x21, 32))}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d", "%q"} {
		for _, v := range []any{r, *r, []*Record{r}, map[string]Record{"a": *r}, struct{ R *Record }{r}} {
			got := fmt.Sprintf(verb, v)
			if !strings.Contains(got, want) {
				t.Fatalf("%s of %T prints %q, want %q in it", verb, v, got, want)
			}
			for _, s := range sealed {
				if strings.Contains(strings.ReplaceAll(got, r.ID.String(), ""), s) {
					t.Fatalf("%s of %T prints a sealed value: %q", verb, v, got)
				}
			}
		}
	}
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"Secret"`, `"Key"`, `"Claims"`, rawClaim} {
		if bytes.Contains(out, []byte(field)) {
			t.Fatalf("the JSON of a record holds %s: %s", field, out)
		}
	}
}

// The directory and each file are the operator's alone.
func TestModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no modes")
	}
	dir := filepath.Join(t.TempDir(), "swaps")
	s, err := OpenStore(dir, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	r := create(t, s, claimed(t))
	for path, want := range map[string]os.FileMode{dir: 0o700, s.path(r.ID): 0o600} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s: %v, %v, want mode %o", path, info.Mode().Perm(), err, want)
		}
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o602} {
		if err := os.Chmod(s.path(r.ID), mode); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Get(r.ID); !errors.Is(err, ErrRecord) {
			t.Fatalf("a file of mode %o: %v, want ErrRecord", mode, err)
		}
		// A store with a record it does not read takes no new swap.
		if err := s.Create(responded(t)); !errors.Is(err, ErrRecord) {
			t.Fatalf("Create beside a file of mode %o: %v, want ErrRecord", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o750, 0o705, 0o720, 0o702} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStore(dir, testPassphrase); !errors.Is(err, ErrStore) {
			t.Fatalf("a directory of mode %o: %v, want ErrStore", mode, err)
		}
	}
	if _, err := OpenStore(filepath.Join(t.TempDir(), "swaps"), ""); !errors.Is(err, ErrStore) {
		t.Fatalf("an empty passphrase: %v, want ErrStore", err)
	}
}

// rewrite changes a record's file as JSON and puts it back.
func rewrite(t *testing.T, path string, change func(f map[string]any)) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	change(f)
	if data, err = json.Marshal(f); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Parameters outside the keystore's range are refused before a key is
// derived: a file that asks for 64 GiB is not served.
func TestKDFRange(t *testing.T) {
	calls := fastStretch(t)
	for _, k := range []kdf{{3, 64 << 20, 4}, {3, 1<<20 + 1, 4}, {3, 64<<10 - 1, 4}, {2, 64 << 10, 4}, {17, 64 << 10, 4}, {3, 64 << 10, 0}, {3, 64 << 10, 17}} {
		s := newStore(t)
		r := create(t, s, claimed(t))
		rewrite(t, s.path(r.ID), func(f map[string]any) { f["kdf"] = k })
		derived := *calls
		if _, err := s.Get(r.ID); !errors.Is(err, ErrRecord) {
			t.Fatalf("parameters %+v: %v, want ErrRecord", k, err)
		}
		if *calls != derived {
			t.Fatalf("parameters %+v: a key was derived", k)
		}
	}
	for _, k := range []kdf{{3, 64 << 10, 1}, {16, 64 << 10, 16}} {
		if !k.ok() {
			t.Fatalf("parameters %+v are inside the range", k)
		}
	}
	// A salt or a nonce of another length is refused the same way.
	for _, field := range []string{"salt", "nonce"} {
		s := newStore(t)
		r := create(t, s, claimed(t))
		rewrite(t, s.path(r.ID), func(f map[string]any) { f[field] = []byte{1, 2, 3} })
		if _, err := s.Get(r.ID); !errors.Is(err, ErrRecord) {
			t.Fatalf("a %s of three bytes: %v, want ErrRecord", field, err)
		}
	}
}

// A secret is for one swap and an offer for one taker at a time (rows 17 and
// 21 of the abort table, at the store).
func TestCreateRefusesAHashHeldAndAnOpenOffer(t *testing.T) {
	s := newStore(t)
	first := create(t, s, sampleRecord(t, Initiator))

	// variant returns a record of other terms: another lock height, and
	// with a secret of its own unless it keeps the first one's.
	variant := func(height int64, secret byte, offer ID) *Record {
		r := sampleRecord(t, Initiator)
		r.Secret = (*[32]byte)(fill(secret, 32))
		r.Terms.Hash = sha256.Sum256(r.Secret[:])
		r.Terms.Initiator.LockHeight = height
		r.OfferID = offer
		r.ID, _ = r.Terms.ID()
		return r
	}
	for name, r := range map[string]*Record{
		"the same record":                  sampleRecord(t, Initiator),
		"the hash under other terms":       variant(1_500, 0x21, ID{}),
		"the offer while its swap is open": variant(1_500, 0x31, first.OfferID),
	} {
		if err := s.Create(r); !errors.Is(err, ErrHeld) {
			t.Fatalf("%s: %v, want ErrHeld", name, err)
		}
	}
	// Swaps of no offer do not stand in each other's way.
	create(t, s, variant(1_500, 0x41, ID{}))
	create(t, s, variant(1_500, 0x51, ID{}))

	// Once the first swap is closed its offer can be taken again.
	first.Entries = append(first.Entries, Entry{Kind: EntryWithdrawn}, Entry{Kind: EntryClosed, Outcome: OutcomeClean})
	if err := s.Put(first); err != nil {
		t.Fatal(err)
	}
	// An entry after the close, as a refund sent later is, does not open the
	// swap again: its offer is free, and stays free.
	first.Entries = append(first.Entries, Entry{Kind: EntrySecretSeen, Lock: LockI, TxID: txRefund})
	if err := s.Put(first); err != nil || !first.Closed() {
		t.Fatalf("an entry after the close: %v, closed %v", err, first.Closed())
	}
	second := create(t, s, variant(1_500, 0x31, first.OfferID))
	// And its hash stays held for good.
	if err := s.Create(variant(1_600, 0x21, ID{})); !errors.Is(err, ErrHeld) {
		t.Fatalf("the hash of a closed swap: %v, want ErrHeld", err)
	}

	ids, err := s.List()
	if err != nil || len(ids) != 4 || !slices.IsSortedFunc(ids, func(a, b ID) int { return bytes.Compare(a[:], b[:]) }) || !slices.Contains(ids, second.ID) {
		t.Fatalf("List: %v, %v, want the four records in order", ids, err)
	}
	// Files that are no record's are passed over.
	for _, name := range []string{"notes.txt", "." + first.ID.String() + ".json.1.tmp", strings.ToUpper(hex.EncodeToString(fill(0xab, 32))) + ".json"} {
		if err := os.WriteFile(filepath.Join(s.dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if again, err := s.List(); err != nil || !slices.Equal(again, ids) {
		t.Fatalf("List beside other files: %v, %v", again, err)
	}
}

// A second run of the program reads what the first wrote, and another
// passphrase reads nothing and writes nothing new.
func TestASecondRunAndAnotherPassphrase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "swaps")
	s, err := OpenStore(dir, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	r := create(t, s, claimed(t))
	if _, err := s.Get(ID{1}); !errors.Is(err, ErrNoRecord) {
		t.Fatalf("an identifier the store does not hold: %v, want ErrNoRecord", err)
	}

	again, err := OpenStore(dir, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	got, err := again.Get(r.ID)
	if err != nil || !sameRecord(got, r) {
		t.Fatalf("the second run: %v, %v", got, err)
	}
	got.Entries = append(got.Entries, Entry{Kind: EntryRaise, Lock: LockR, TxID: txRefund, Spends: txClaim, Raw: rawPublic})
	if err := again.Put(got); err != nil {
		t.Fatalf("the second run's write: %v", err)
	}
	// The second run seals under the salt the first drew, a new record too:
	// a store has one key however often its program starts.
	another := sampleRecord(t, Responder)
	another.Terms.Hash, another.OfferID = sha256.Sum256([]byte("another swap")), ID{}
	another.ID, _ = another.Terms.ID()
	create(t, again, another)
	for _, id := range []ID{r.ID, another.ID} {
		if salt := saltOf(t, again.path(id)); !bytes.Equal(salt, s.salt) || len(again.keys) != 1 {
			t.Fatalf("record %s is not under the first run's salt, or the run derived %d keys", id, len(again.keys))
		}
	}
	// So does a run whose first call writes a copy another run read.
	third, err := OpenStore(dir, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	got.Entries = append(got.Entries, Entry{Kind: EntryRaise, Lock: LockR, TxID: txFunding, Spends: txRefund, Raw: rawPublic})
	if err := third.Put(got); err != nil || !bytes.Equal(saltOf(t, third.path(r.ID)), s.salt) || len(third.keys) != 1 {
		t.Fatalf("a third run's first write: %v, or another salt, or %d keys derived", err, len(third.keys))
	}
	// The first run's copy is now behind the disk.
	r.Entries = append(r.Entries, Entry{Kind: EntryClosed, Outcome: OutcomeComplete})
	if err := s.Put(r); !errors.Is(err, ErrMoved) {
		t.Fatalf("the first run's write after the second's: %v, want ErrMoved", err)
	}
	if fromFirst, err := s.Get(r.ID); err != nil || !sameRecord(fromFirst, got) {
		t.Fatalf("the first run reads the second's write: %v, %v", fromFirst, err)
	}

	other, err := OpenStore(dir, testPassphrase+" ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Get(r.ID); !errors.Is(err, ErrRecord) {
		t.Fatalf("another passphrase: %v, want ErrRecord", err)
	}
	if err := other.Create(responded(t)); !errors.Is(err, ErrRecord) {
		t.Fatalf("a new record under another passphrase: %v, want ErrRecord", err)
	}
}

// saltOf reads the salt of a record's file.
func saltOf(t testing.TB, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil || len(f.Salt) == 0 {
		t.Fatalf("no salt in %s: %v", path, err)
	}
	return f.Salt
}

// A record whose file would be longer than a read takes is not written. The
// other party chooses the size of its own funding, and a file the store
// cannot read back is a swap nobody can drive.
func TestARecordTooLongIsNotWritten(t *testing.T) {
	s := newStore(t)
	r := create(t, s, claimed(t))
	long, err := s.Get(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	long.Entries = append(long.Entries, Entry{Kind: EntryLockSeen, Lock: LockR, TxID: txRefund, Value: 50_000_000,
		Height: 311, Block: block, Raw: strings.Repeat("f1", maxRecordBytes/2)})
	if err := s.Put(long); !errors.Is(err, ErrRecord) {
		t.Fatalf("Put of a record over the limit: %v, want ErrRecord", err)
	}
	got, err := s.Get(r.ID)
	if err != nil || !sameRecord(got, r) {
		t.Fatalf("the record after the refused write: %v, %v", got, err)
	}
	got.Entries = append(got.Entries, Entry{Kind: EntryRaise, Lock: LockR, TxID: txRefund, Spends: txClaim, Raw: rawPublic})
	if err := s.Put(got); err != nil {
		t.Fatalf("the next write: %v", err)
	}
}

// A file over the limit is refused by its size, before a read takes it into memory.
func TestARecordTooLongIsNotRead(t *testing.T) {
	s := newStore(t)
	r := create(t, s, claimed(t))
	if err := os.Truncate(s.path(r.ID), maxRecordBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(r.ID); !errors.Is(err, ErrRecord) || !strings.Contains(err.Error(), "16 MiB at most") {
		t.Fatalf("Get of a file over the limit: %v, want the refusal of its size", err)
	}
}

// TestANewDirectoryIsSynced holds that a directory OpenStore makes is on disk
// before a record goes into it: one level is made, and its parent is synced
// on every open, since an open that failed at the sync leaves the directory
// behind. A path that is no directory is refused.
func TestANewDirectoryIsSynced(t *testing.T) {
	var synced []string
	fail := error(nil)
	real := syncDir
	syncDir = func(dir string) error {
		synced = append(synced, dir)
		return errors.Join(fail, real(dir))
	}
	t.Cleanup(func() { syncDir = real })

	// The parent is the one of the directory itself: a temporary directory can
	// lie behind a link, as on macOS.
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, "swaps")
	if _, err := OpenStore(dir, testPassphrase); err != nil || !slices.Equal(synced, []string{parent}) {
		t.Fatalf("OpenStore of a new directory: %v, synced %v, want its parent", err, synced)
	}
	if _, err := OpenStore(dir+string(filepath.Separator), testPassphrase); err != nil || !slices.Equal(synced, []string{parent, parent}) {
		t.Fatalf("OpenStore of the directory it made, named with a separator at its end: %v, synced %v, want its parent again", err, synced)
	}
	fail = errors.New("the sync failed")
	more := filepath.Join(parent, "more")
	for range 2 { // the second open finds the directory the first one made
		if _, err := OpenStore(more, testPassphrase); !errors.Is(err, ErrStore) || !strings.Contains(err.Error(), fail.Error()) {
			t.Fatalf("OpenStore with a parent that is not synced: %v, want ErrStore", err)
		}
	}
	fail = nil
	if _, err := OpenStore(more, testPassphrase); err != nil {
		t.Fatalf("OpenStore once the parent is synced: %v", err)
	}
	if _, err := OpenStore(filepath.Join(parent, "two", "levels"), testPassphrase); !errors.Is(err, ErrStore) {
		t.Fatalf("OpenStore two levels below a directory: %v, want ErrStore", err)
	}
	file := filepath.Join(parent, "a-file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(file, testPassphrase); !errors.Is(err, ErrStore) {
		t.Fatalf("OpenStore of a file: %v, want ErrStore", err)
	}
	// A link to the directory, and a relative name of it, sync the parent of
	// the directory itself.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err == nil {
		if _, err := OpenStore(link, testPassphrase); err != nil || synced[len(synced)-1] != parent {
			t.Fatalf("OpenStore through a link: %v, synced %v last, want %v", err, synced[len(synced)-1], parent)
		}
	}
	t.Chdir(dir)
	for _, name := range []string{".", filepath.Join("..", "swaps")} {
		synced = nil
		if _, err := OpenStore(name, testPassphrase); err != nil || !slices.Equal(synced, []string{parent}) {
			t.Fatalf("OpenStore of %q from inside the directory: %v, synced %v, want %v", name, err, synced, parent)
		}
	}
	// A working directory that is itself reached through a link: a relative
	// name is taken from the directory the process is in, not from the link.
	if wd := filepath.Join(t.TempDir(), "wd"); os.Symlink(dir, wd) == nil {
		t.Chdir(wd)
		for name, want := range map[string]string{".": dir, filepath.Join("..", "more"): more} {
			synced = nil
			if s, err := OpenStore(name, testPassphrase); err != nil || s.dir != want || !slices.Equal(synced, []string{parent}) {
				t.Fatalf("OpenStore of %q from a linked working directory: %v, synced %v, want the store in %s", name, err, synced, want)
			}
		}
	}
	// On Windows a directory handle is not synced, and syncDir asks nothing.
	if err := real(filepath.Join(parent, "none")); err == nil && runtime.GOOS != "windows" {
		t.Fatal("the sync of a directory that does not exist gave no error")
	}
}

// TestAReadSyncsTheDirectory holds that a record a read returns is on disk. A
// write that failed after its rename leaves a file the next read finds, and a
// party acts on what it reads: the directory is synced before the file is
// read, and a sync that fails gives no record.
func TestAReadSyncsTheDirectory(t *testing.T) {
	s := newStore(t)
	r := create(t, s, sampleRecord(t, Initiator))
	var synced []string
	fail := errors.New("the sync failed")
	real := syncDir
	syncDir = func(dir string) error {
		synced = append(synced, dir)
		return errors.Join(fail, real(dir))
	}
	t.Cleanup(func() { syncDir = real })
	if got, err := s.Get(r.ID); !errors.Is(err, ErrStore) || got != nil {
		t.Fatalf("Get with a directory that is not synced: %v, %v, want ErrStore and no record", got, err)
	}
	fail = nil
	if got, err := s.Get(r.ID); err != nil || !sameRecord(got, r) || !slices.Equal(synced, []string{s.dir, s.dir}) {
		t.Fatalf("Get: %v, %v, synced %v, want the store's directory each time", got, err, synced)
	}
}

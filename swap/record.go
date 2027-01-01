// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
)

// Role is the part a party takes in a swap.
type Role string

const (
	Initiator Role = "initiator" // draws the secret, funds lock I first, claims lock R
	Responder Role = "responder" // funds lock R second, claims lock I with the secret
)

// Which names one of the two locks of a swap.
type Which int

const (
	LockI Which = iota + 1 // the initiator's lock, funded first
	LockR                  // the responder's lock, funded second
)

// Tip is a chain's tip as the party's own node gave it.
type Tip struct {
	Height int64  `json:"height"`
	Hash   string `json:"hash"`
}

// The kinds of an entry, each written before the step it names. A party
// funds and refunds its own lock, and sees and claims the other party's.
const (
	EntryFundIntent = "fund-intent" // the party is about to build its funding
	EntryFunded     = "funded"      // the signed funding and its outpoint
	// EntryLockSeen holds the other party's lock: outpoint, value, block, bytes.
	EntryLockSeen = "lock-seen"
	// EntryClaimIntent names the one output the party claims. An initiator's
	// secret is possibly public from the first signed claim of it on.
	EntryClaimIntent = "claim-intent"
	// EntryClaim names a signed claim. Its bytes are in Record.Claims.
	EntryClaim = "claim"
	// EntrySecretSeen names the spend that showed the secret: one a chain
	// holds, or the party's own claim once a node took it.
	EntrySecretSeen = "secret-seen"
	EntryRefund     = "refund" // a signed refund of the party's lock
	// EntryRaise holds a signed transaction that raises a fee and is no claim.
	EntryRaise = "raise"
	// EntryClaimAhead holds a responder's claim of lock I signed ahead of its
	// secret, and EntryRefundAhead a refund of the party's lock signed ahead of
	// its height: copies for another to send. No machine reads or sends one.
	EntryClaimAhead  = "claim-ahead"
	EntryRefundAhead = "refund-ahead"
	EntryWithdrawn   = "withdrawn" // the party gave the swap up before it funded
	EntryClosed      = "closed"    // the outcome and the block of the last spend
)

// The outcomes of a closed swap.
const (
	OutcomeClean    = "clean"
	OutcomeComplete = "complete"
	OutcomeRefunded = "refunded"
	OutcomeLost     = "lost"
)

// Entry is one line of a record: what the party was about to do, or what
// its node showed it. Entries are written in order and never changed. Time
// is the writer's clock in UTC seconds. TxID and Index name a transaction or
// an outpoint, Value an output's value, Height and Block the block of it. For
// a claim, a raise or a refund the party signed, Height is the tip it was signed
// at. A refund names the output it spends: Spends is that output's funding
// transaction and Index its index. A raise names the transaction it spends:
// Spends is the claim's identifier, or that of the raise before it. A refund
// signed ahead names its output as a refund does. A claim signed ahead names
// the output it spends with TxID and Index and holds no identifier of its own:
// on Bitcoin, Litecoin and Dogecoin that changes with the secret.
type Entry struct {
	Kind   string `json:"kind"`
	Lock   Which  `json:"lock,omitempty"`
	Time   int64  `json:"time"`
	TxID   string `json:"txid,omitempty"`
	Spends string `json:"spends,omitempty"`
	Index  uint32 `json:"index,omitempty"`
	Value  int64  `json:"value,omitempty"`
	Height int64  `json:"height,omitempty"`
	Block  string `json:"block,omitempty"`
	// Raw is a transaction in lowercase hex. A claim a machine signed is never
	// here: its bytes are sealed. A claim signed ahead stands here, readable,
	// and nothing checks that its place for the secret is empty.
	Raw     string `json:"raw,omitempty"`
	Outcome string `json:"outcome,omitempty"`
}

// Record is one swap as a Store keeps it. The fields from Secret on are
// sealed on disk; the others are readable there and bound to the sealed part.
type Record struct {
	// ID is the terms' identifier, OfferID the answered offer's, or zero.
	ID, OfferID ID
	Role        Role
	Terms       Terms
	// TipI and TipR are the two chains' tips when the terms were stored.
	TipI, TipR Tip
	Entries    []Entry
	// Secret is an initiator's from the start, a responder's once a chain
	// showed it. Key is the party's private key on the chain that is not
	// Soqucoin, 32 bytes, made for this swap.
	Secret *[32]byte `json:"-"`
	Key    []byte    `json:"-"`
	// Claims holds each finished claim in hex, by its transaction identifier.
	Claims map[string]string `json:"-"`
	// read counts the entries the store last read or wrote for this copy.
	read int
}

// Format prints the identifier, the role and the count of entries under every verb.
func (r Record) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "swap %s (%s, %d entries)", r.ID, r.Role, len(r.Entries))
}

// Closed reports whether an entry closed the swap. A later entry does not open it.
func (r *Record) Closed() bool {
	return slices.ContainsFunc(r.Entries, func(e Entry) bool { return e.Kind == EntryClosed })
}

// MaxAhead is how many copies of each kind a record takes, and MaxAheadBytes
// the longest transaction a copy holds. A file has a ceiling, and past it no
// write passes, a refund's entry included: copies at both limits leave the
// file to the machines' entries.
const (
	MaxAhead      = 24
	MaxAheadBytes = 16 << 10
)

// Ahead returns the copies of a kind, EntryClaimAhead or EntryRefundAhead,
// that the record holds, in the order written. A wallet names a claim copy
// to a helper by the SHA-256 of the bytes in Raw.
func (r *Record) Ahead(kind string) []Entry {
	var out []Entry
	for _, e := range r.Entries {
		if e.Kind == kind && (kind == EntryClaimAhead || kind == EntryRefundAhead) {
			out = append(out, e)
		}
	}
	return out
}

// kinds holds, for each kind of entry, the lock it names (the party's own, the
// other party's, either or none) and whether it carries an identifier and bytes.
var kinds = map[string]struct {
	lock      string
	txid, raw bool
}{
	EntryFundIntent:  {"own", false, false},
	EntryFunded:      {"own", true, true},
	EntryRefund:      {"own", true, true},
	EntryLockSeen:    {"their", true, true},
	EntryClaimIntent: {"their", true, false},
	EntryClaim:       {"their", true, false},
	EntrySecretSeen:  {"either", true, false},
	EntryRaise:       {"their", true, true},
	EntryClaimAhead:  {"their", true, true},
	EntryRefundAhead: {"own", true, true},
	EntryWithdrawn:   {"", false, false},
	EntryClosed:      {"", false, false},
}

// isHex reports whether s is lowercase hex, of n bytes when n is not zero.
func isHex(s string, n int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(b) == s && (n == 0 || len(b) == n)
}

// check refuses with ErrRecord a record whose parts do not fit each other.
func (r *Record) check() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w %s: %s", ErrRecord, r.ID, fmt.Sprintf(format, a...))
	}
	if id, err := r.Terms.ID(); err != nil || id != r.ID {
		return bad("the identifier is not that of the terms")
	}
	if !isHex(r.TipI.Hash, 32) || !isHex(r.TipR.Hash, 32) || (r.TipI.Height|r.TipR.Height)>>32 != 0 {
		return bad("a tip's hash is not 32 bytes in lowercase hex, or its height is not below 2^32")
	}
	own, theirs, mine := r.Terms.Initiator, r.Terms.Responder, LockI
	if r.Role == Responder {
		own, theirs, mine = theirs, own, LockR
	} else if r.Role != Initiator {
		return bad("the role is not known")
	}
	// On the other chain the party's key refunds its own lock or claims the other's.
	keyHash := own.RefundKeyHash
	if own.Chain == lockpair.Soqucoin {
		keyHash = theirs.ClaimKeyHash
	} else if theirs.Chain != lockpair.Soqucoin {
		return bad("neither chain is Soqucoin")
	}
	key, err := otherchain.NewKey(r.Key)
	if kh := key.KeyHash(); err != nil || !bytes.Equal(kh[:], keyHash) {
		return bad("the key is not the one the terms name")
	}
	if r.Secret != nil && sha256.Sum256(r.Secret[:]) != r.Terms.Hash {
		return bad("the secret is not the one of the terms' hash")
	}
	if r.Role == Initiator && r.Secret == nil {
		return bad("an initiator's record holds no secret")
	}

	var fundIntent, funded, withdrawn, secretSeen, closed bool
	seen, claimed, raised, claimAt := map[string]bool{}, map[string]bool{}, map[string]bool{}, ""
	copies := map[string]int{}
	for i, e := range r.Entries {
		k, known := kinds[e.Kind]
		if !known {
			return bad("entry %d is of a kind this version does not know", i)
		}
		named := map[string]bool{"": e.Lock == 0, "own": e.Lock == mine, "their": e.Lock == LockI+LockR-mine,
			"either": e.Lock == LockI || e.Lock == LockR}
		if !named[k.lock] {
			return bad("entry %d, %s, names the wrong lock", i, e.Kind)
		}
		// The kinds that name what they spend.
		spends := e.Kind == EntryRefund || e.Kind == EntryRaise || e.Kind == EntryRefundAhead
		if k.txid != (e.TxID != "") || k.raw != (e.Raw != "") || (k.txid && !isHex(e.TxID, 32)) ||
			!isHex(e.Raw, 0) || !isHex(e.Block, 0) || (e.Kind == EntryClosed) != (e.Outcome != "") ||
			spends != isHex(e.Spends, 32) || (!spends && e.Spends != "") {
			return bad("entry %d, %s, holds a field it does not carry, lacks one, or one is not lowercase hex", i, e.Kind)
		}
		at, follows := fmt.Sprintf("%s:%d", e.TxID, e.Index), true
		switch e.Kind {
		case EntryFundIntent:
			// One funding a record, and none once it is closed: a second output
			// opens with the same secret. A responder funds only after it saw lock I.
			follows = !fundIntent && !withdrawn && !closed && (r.Role == Initiator || len(seen) > 0)
			fundIntent = true
		case EntryFunded:
			follows, funded = fundIntent && !funded && !closed, true
		case EntryRefund, EntryRefundAhead:
			follows = funded
		case EntryClaimAhead:
			// Of an output the record noted, and a responder's alone: an initiator
			// holds the secret, and a copy of its claim serves only someone it
			// gave the secret to. It is no intent and no signed claim.
			follows = r.Role == Responder && seen[at]
		case EntryLockSeen:
			// At the amount or more, in a block a reorganisation shows against.
			follows = e.Value >= theirs.Amount && e.Height > 0 && isHex(e.Block, 32)
			seen[at] = true
		case EntryClaimIntent:
			// After the party's own funding and, for a responder, the spend
			// that showed the secret. One output a swap.
			follows = funded && r.Secret != nil && (r.Role == Initiator || secretSeen) && seen[at] &&
				(claimAt == "" || claimAt == at)
			claimAt = at
		case EntryClaim:
			follows = claimAt != "" && r.Claims[e.TxID] != "" && isHex(r.Claims[e.TxID], 0)
			claimed[e.TxID] = true
		case EntryRaise:
			// It spends a claim the record holds, or a raise before it, and never itself.
			follows, raised[e.TxID] = e.Spends != e.TxID && (claimed[e.Spends] || raised[e.Spends]), true
		case EntrySecretSeen:
			follows, secretSeen = r.Secret != nil, true
		case EntryWithdrawn:
			follows, withdrawn = !fundIntent, true
		case EntryClosed:
			follows, closed = slices.Contains([]string{OutcomeClean, OutcomeComplete, OutcomeRefunded, OutcomeLost}, e.Outcome), true
		}
		if !follows {
			return bad("entry %d, %s, does not follow from the entries before it", i, e.Kind)
		}
		if e.Kind == EntryClaimAhead || e.Kind == EntryRefundAhead {
			if e.Block != "" {
				return bad("entry %d, %s, names a block, and a copy names none", i, e.Kind)
			}
			if len(e.Raw) > 2*MaxAheadBytes {
				return bad("entry %d, %s, is longer than the %d bytes a copy takes", i, e.Kind, MaxAheadBytes)
			}
			if copies[e.Kind]++; copies[e.Kind] > MaxAhead {
				return bad("entry %d, %s, is one more than the %d copies of a kind a record takes", i, e.Kind, MaxAhead)
			}
		}
	}
	if len(claimed) != len(r.Claims) {
		return bad("a sealed claim that no entry names")
	}
	if r.Role == Responder && r.Secret != nil && !secretSeen {
		return bad("a responder's record holds a secret and no entry that saw it on a chain")
	}
	return nil
}

// extends reports whether r is old with nothing dropped or changed: the role,
// the offer, the tips, and every entry and claim of old in its place. Both passed
// check under one identifier, so the terms, the key and a secret cannot differ.
func (r *Record) extends(old *Record) bool {
	if r.Role != old.Role || r.OfferID != old.OfferID || r.TipI != old.TipI || r.TipR != old.TipR ||
		len(r.Entries) < len(old.Entries) || !slices.Equal(r.Entries[:len(old.Entries)], old.Entries) {
		return false
	}
	for id, raw := range old.Claims {
		if r.Claims[id] != raw {
			return false
		}
	}
	return true
}

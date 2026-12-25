// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

// Package swap holds the messages of a cross-chain swap, version 1: the
// offer a maker posts, the request a taker answers it with, and the terms the
// two then lock coins under.
//
// Each message has one byte form: JSON with the keys in byte order, no space,
// every field present, amounts as decimal strings of the chain's base unit
// and byte strings in lowercase hex. A chain is named by a short name and a
// network by the hash of its genesis block. The SHA-256 of the bytes is the
// message's identifier. No message is signed here and none carries a secret.
//
// A parser accepts bytes only when they equal the bytes Encode writes for
// what it read. Spaces, another key order, a duplicate key, an escape, an
// unknown field and a number in another notation are all refused by that one
// comparison, so two programs that accept the same bytes hold the same
// values.
//
// The messages decide nothing about a coin. A party funds a lock only after
// it derived the contract from the terms and compared it with its own node's
// chain (packages htlc and otherchain), and related the two lock heights
// (package lockpair).
package swap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/otherchain"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// ErrMessage reports a message that is refused: bytes that are not the
// canonical form, a value out of its range, or a message that does not agree
// with the one it answers.
var ErrMessage = errors.New("swap: the message is refused")

const (
	// Version is the version of the messages this package reads and writes.
	Version = 1
	// MaxMessageBytes is the longest message a parser reads.
	MaxMessageBytes = 4096
	// MaxAnswerSeconds is the longest an offer lets a taker wait for the
	// maker's answer.
	MaxAnswerSeconds = 3600
	// MaxBoards is the most boards an offer names.
	MaxBoards = 8
	// maxTime bounds a time in UTC seconds. Every JSON number of a message
	// is below 2^32, which each reader holds exactly.
	maxTime = 1<<32 - 1
	// mainnet is the name NetworkName gives a chain's main network.
	mainnet = string(otherchain.Mainnet)
)

// ID is the identifier of a message: the SHA-256 of its bytes.
type ID [32]byte

// String returns the identifier in lowercase hex.
func (id ID) String() string { return hex.EncodeToString(id[:]) }

// Side is one coin of a swap: a chain, one of its networks and an amount.
type Side struct {
	Chain lockpair.Chain
	// Network is the hash of the network's genesis block in lowercase hex,
	// as the chain's node gives it for block 0.
	Network string
	// Amount is in the chain's base unit.
	Amount int64
}

// Lock is one contract as the terms state it.
type Lock struct {
	// Side holds the chain, the network and the value of the contract's
	// output.
	Side
	// ClaimKeyHash and RefundKeyHash are 32 bytes on Soqucoin, the SHA-256
	// of the public key, and 20 on the other chains, its HASH160.
	ClaimKeyHash  []byte
	RefundKeyHash []byte
	// LockHeight is the height from which the funder's refund is valid, the
	// message's lock_time.
	LockHeight int64
}

// Terms are what the two parties agreed. Hash is the SHA-256 of the secret,
// which is no part of them. The initiator's lock pays the responder's claim
// key or, from its height, the initiator's refund key; the responder's lock
// the other way round.
type Terms struct {
	Version   int
	Hash      [32]byte
	Initiator Lock
	Responder Lock
}

// Offer is what a maker posts: the coin it gives and the coin it wants. It
// holds no hash and none of the swap's key hashes.
type Offer struct {
	Version int
	Gives   Side
	Wants   Side
	// AnswerSeconds is the longest a taker waits for the maker's answer.
	AnswerSeconds int64
	// Expires is the end of the offer in UTC seconds.
	Expires int64
	// Boards are the host names the maker posted the offer to, ascending.
	Boards []string
	// OfferKeyHash is the SHA-256 of the public key made for this offer,
	// which signs the offer and the acceptance and never holds a coin.
	OfferKeyHash [32]byte
}

// Request is a taker's answer to an offer.
type Request struct {
	OfferID ID
	// ClaimKeyHash is the taker's key on the chain of the coin the maker
	// gives; RefundKeyHash its key on the chain of the coin the maker wants.
	ClaimKeyHash  []byte
	RefundKeyHash []byte
	// AnswerBy is the end of the taker's wait in UTC seconds: the time it
	// sent the request plus the offer's AnswerSeconds.
	AnswerBy int64
}

// networks holds, for each chain, the name of the network each genesis hash
// stands for. Soqucoin's are those of package types, the other chains' those
// of package otherchain. A hash alone names no network: Soqucoin's regtest
// and Dogecoin's regtest share one.
var networks = func() map[lockpair.Chain]map[string]string {
	m := map[lockpair.Chain]map[string]string{lockpair.Soqucoin: {}}
	for _, n := range []types.Network{types.Mainnet, types.Stagenet, types.Regtest} {
		m[lockpair.Soqucoin][n.GenesisHash] = n.Name
	}
	for _, c := range []otherchain.Chain{otherchain.Bitcoin, otherchain.Litecoin, otherchain.Dogecoin} {
		m[lockpair.Chain(c)] = map[string]string{}
		for _, n := range []otherchain.Network{otherchain.Mainnet, otherchain.Testnet, otherchain.Regtest} {
			p, err := otherchain.ParamsFor(c, n)
			if err != nil {
				panic(err)
			}
			for _, g := range p.GenesisHashes() {
				m[lockpair.Chain(c)][g] = string(n)
			}
		}
	}
	return m
}()

// NetworkName returns the name of the network a genesis hash stands for on a
// chain: "mainnet", "stagenet", "testnet" or "regtest". It reports false for
// a chain the messages do not carry and for a hash that is not one of the
// chain's.
func NetworkName(chain lockpair.Chain, genesis string) (string, bool) {
	name, ok := networks[chain][genesis]
	return name, ok
}

// refuse returns ErrMessage with the reason.
func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMessage, fmt.Sprintf(format, a...))
}

// keyHashLen is the length of a key hash on a chain.
func keyHashLen(c lockpair.Chain) int {
	if c == lockpair.Soqucoin {
		return sha256.Size
	}
	return 20
}

// check refuses a side whose chain and network are not a pair the package
// holds, and an amount below one base unit.
func (s Side) check(what string) error {
	if _, ok := NetworkName(s.Chain, s.Network); !ok {
		return refuse("%s: the genesis hash %q is not one of chain %q", what, s.Network, s.Chain)
	}
	if s.Amount < 1 {
		return refuse("%s: the amount is %d", what, s.Amount)
	}
	return nil
}

// checkPair refuses two sides on one chain, and a main network paired with
// any other. Both sides passed check.
func checkPair(a, b Side) error {
	if a.Chain == b.Chain {
		return refuse("both sides are on chain %q", a.Chain)
	}
	an, _ := NetworkName(a.Chain, a.Network)
	bn, _ := NetworkName(b.Chain, b.Network)
	if (an == mainnet) != (bn == mainnet) {
		return refuse("%s %s is paired with %s %s", a.Chain, an, b.Chain, bn)
	}
	return nil
}

// check refuses a lock with a key hash of the wrong length for its chain or
// a lock height a node would read as a time.
func (l Lock) check(what string) error {
	if err := l.Side.check(what); err != nil {
		return err
	}
	if n := keyHashLen(l.Chain); len(l.ClaimKeyHash) != n || len(l.RefundKeyHash) != n {
		return refuse("%s: key hashes of %d and %d bytes, want %d on %s",
			what, len(l.ClaimKeyHash), len(l.RefundKeyHash), n, l.Chain)
	}
	if l.LockHeight < 1 || l.LockHeight > int64(htlc.MaxLockHeight) {
		return refuse("%s: the lock time %d is not a block height from 1 to %d", what, l.LockHeight, htlc.MaxLockHeight)
	}
	return nil
}

func (t Terms) check() error {
	if t.Version != Version {
		return refuse("version %d, want %d", t.Version, Version)
	}
	if err := t.Initiator.check("the initiator's lock"); err != nil {
		return err
	}
	if err := t.Responder.check("the responder's lock"); err != nil {
		return err
	}
	return checkPair(t.Initiator.Side, t.Responder.Side)
}

// isHost reports whether h is a host name in the one form an offer carries:
// labels of lowercase letters, digits and hyphens, joined by dots.
func isHost(h string) bool {
	if len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func (o Offer) check() error {
	if o.Version != Version {
		return refuse("version %d, want %d", o.Version, Version)
	}
	if err := o.Gives.check("gives"); err != nil {
		return err
	}
	if err := o.Wants.check("wants"); err != nil {
		return err
	}
	if err := checkPair(o.Gives, o.Wants); err != nil {
		return err
	}
	if o.AnswerSeconds < 1 || o.AnswerSeconds > MaxAnswerSeconds {
		return refuse("answer_seconds is %d, want 1 to %d", o.AnswerSeconds, MaxAnswerSeconds)
	}
	if o.Expires < 1 || o.Expires > maxTime {
		return refuse("expires is %d", o.Expires)
	}
	if len(o.Boards) < 1 || len(o.Boards) > MaxBoards {
		return refuse("%d boards, want 1 to %d", len(o.Boards), MaxBoards)
	}
	for i, h := range o.Boards {
		if !isHost(h) {
			return refuse("board %q is not a host name in lowercase", h)
		}
		if i > 0 && o.Boards[i-1] >= h {
			return refuse("board %q does not sort after %q", h, o.Boards[i-1])
		}
	}
	return nil
}

func (r Request) check() error {
	for _, k := range [][]byte{r.ClaimKeyHash, r.RefundKeyHash} {
		if len(k) != 20 && len(k) != sha256.Size {
			return refuse("a key hash of %d bytes", len(k))
		}
	}
	if r.AnswerBy < 1 || r.AnswerBy > maxTime {
		return refuse("answer_by is %d", r.AnswerBy)
	}
	return nil
}

func (s Side) encode() string {
	return fmt.Sprintf(`{"amount":"%d","chain":"%s","network":"%s"}`, s.Amount, s.Chain, s.Network)
}

func (l Lock) encode() string {
	return fmt.Sprintf(`{"amount":"%d","chain":"%s","claim_key_hash":"%x","lock_time":%d,"network":"%s","refund_key_hash":"%x"}`,
		l.Amount, l.Chain, l.ClaimKeyHash, l.LockHeight, l.Network, l.RefundKeyHash)
}

// Encode returns the canonical bytes of the terms, and ErrMessage for terms
// a parser would refuse.
func (t Terms) Encode() ([]byte, error) {
	if err := t.check(); err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, `{"hash":"%x","initiator_lock":%s,"responder_lock":%s,"version":%d}`,
		t.Hash, t.Initiator.encode(), t.Responder.encode(), t.Version), nil
}

// Encode returns the canonical bytes of the offer, and ErrMessage for an
// offer a parser would refuse.
func (o Offer) Encode() ([]byte, error) {
	if err := o.check(); err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, `{"answer_seconds":%d,"boards":["%s"],"expires":%d,"gives":%s,"offer_key_hash":"%x","version":%d,"wants":%s}`,
		o.AnswerSeconds, strings.Join(o.Boards, `","`), o.Expires, o.Gives.encode(), o.OfferKeyHash, o.Version, o.Wants.encode()), nil
}

// Encode returns the canonical bytes of the request, and ErrMessage for a
// request a parser would refuse.
func (r Request) Encode() ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, `{"answer_by":%d,"claim_key_hash":"%x","offer_id":"%s","refund_key_hash":"%x"}`,
		r.AnswerBy, r.ClaimKeyHash, r.OfferID, r.RefundKeyHash), nil
}

// identify returns the SHA-256 of a message's canonical bytes.
func identify(b []byte, err error) (ID, error) {
	if err != nil {
		return ID{}, err
	}
	return sha256.Sum256(b), nil
}

// ID returns the identifier of the terms.
func (t Terms) ID() (ID, error) { return identify(t.Encode()) }

// ID returns the identifier of the offer.
func (o Offer) ID() (ID, error) { return identify(o.Encode()) }

// ID returns the identifier of the request.
func (r Request) ID() (ID, error) { return identify(r.Encode()) }

// read fills the wire form of a message from its bytes. It is a lax reader:
// what it lets through and the encoder would not write, same refuses.
func read(b []byte, wire any) error {
	if len(b) > MaxMessageBytes {
		return refuse("%d bytes, want %d at most", len(b), MaxMessageBytes)
	}
	if err := json.Unmarshal(b, wire); err != nil {
		return refuse("%v", err)
	}
	return nil
}

// same refuses bytes that are not the canonical bytes of the message read
// from them. Every refusal of a form is made here.
func same(b, canonical []byte, err error) error {
	if err != nil {
		return err
	}
	if !bytes.Equal(b, canonical) {
		return refuse("the bytes are not the canonical form of the message")
	}
	return nil
}

// unhex decodes hex. Digits it cannot read come back as fewer bytes, which
// the encoder then writes differently from the message.
func unhex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

// unhex32 decodes the hex of 32 bytes, and of anything else as zeros.
func unhex32(s string) (out [32]byte) {
	if b := unhex(s); len(b) == len(out) {
		copy(out[:], b)
	}
	return out
}

type wireSide struct {
	Amount  string `json:"amount"`
	Chain   string `json:"chain"`
	Network string `json:"network"`
}

func (w wireSide) side() Side {
	// An amount that is no whole number stays zero, which check refuses.
	amount, _ := strconv.ParseInt(w.Amount, 10, 64)
	return Side{Chain: lockpair.Chain(w.Chain), Network: w.Network, Amount: amount}
}

type wireLock struct {
	wireSide
	ClaimKeyHash  string `json:"claim_key_hash"`
	LockTime      int64  `json:"lock_time"`
	RefundKeyHash string `json:"refund_key_hash"`
}

func (w wireLock) lock() Lock {
	return Lock{Side: w.side(), ClaimKeyHash: unhex(w.ClaimKeyHash), RefundKeyHash: unhex(w.RefundKeyHash), LockHeight: w.LockTime}
}

// ParseTerms reads terms from their canonical bytes and refuses every other
// form with ErrMessage.
func ParseTerms(b []byte) (Terms, error) {
	var w struct {
		Hash      string   `json:"hash"`
		Initiator wireLock `json:"initiator_lock"`
		Responder wireLock `json:"responder_lock"`
		Version   int      `json:"version"`
	}
	if err := read(b, &w); err != nil {
		return Terms{}, err
	}
	t := Terms{Version: w.Version, Hash: unhex32(w.Hash), Initiator: w.Initiator.lock(), Responder: w.Responder.lock()}
	canonical, err := t.Encode()
	if err := same(b, canonical, err); err != nil {
		return Terms{}, err
	}
	return t, nil
}

// ParseOffer reads an offer from its canonical bytes and refuses every other
// form with ErrMessage.
func ParseOffer(b []byte) (Offer, error) {
	var w struct {
		AnswerSeconds int64    `json:"answer_seconds"`
		Boards        []string `json:"boards"`
		Expires       int64    `json:"expires"`
		Gives         wireSide `json:"gives"`
		OfferKeyHash  string   `json:"offer_key_hash"`
		Version       int      `json:"version"`
		Wants         wireSide `json:"wants"`
	}
	if err := read(b, &w); err != nil {
		return Offer{}, err
	}
	o := Offer{Version: w.Version, Gives: w.Gives.side(), Wants: w.Wants.side(), AnswerSeconds: w.AnswerSeconds,
		Expires: w.Expires, Boards: w.Boards, OfferKeyHash: unhex32(w.OfferKeyHash)}
	canonical, err := o.Encode()
	if err := same(b, canonical, err); err != nil {
		return Offer{}, err
	}
	return o, nil
}

// ParseRequest reads a request from its canonical bytes and refuses every
// other form with ErrMessage.
func ParseRequest(b []byte) (Request, error) {
	var w struct {
		AnswerBy      int64  `json:"answer_by"`
		ClaimKeyHash  string `json:"claim_key_hash"`
		OfferID       string `json:"offer_id"`
		RefundKeyHash string `json:"refund_key_hash"`
	}
	if err := read(b, &w); err != nil {
		return Request{}, err
	}
	r := Request{OfferID: unhex32(w.OfferID), ClaimKeyHash: unhex(w.ClaimKeyHash), RefundKeyHash: unhex(w.RefundKeyHash), AnswerBy: w.AnswerBy}
	canonical, err := r.Encode()
	if err := same(b, canonical, err); err != nil {
		return Request{}, err
	}
	return r, nil
}

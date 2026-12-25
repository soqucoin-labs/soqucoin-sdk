// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"bytes"
	"slices"
	"time"
)

// ClockTolerance is how far ahead of the maker's clock a taker's may run
// before CheckRequest refuses its request.
const ClockTolerance = 5 * time.Minute

// Check is the taker's check of an offer it read on a board, at the moment
// now: it refuses an offer that is past its end and one that does not name
// the board. It reads no chain.
func (o Offer) Check(board string, now time.Time) error {
	if err := o.check(); err != nil {
		return err
	}
	if now.Unix() > o.Expires {
		return refuse("the offer ended at %d", o.Expires)
	}
	if !slices.Contains(o.Boards, board) {
		return refuse("the offer does not name the board %q", board)
	}
	return nil
}

// CheckRequest is the maker's check of a request against its own copy of the
// offer, at the moment now, before it draws a secret. It refuses a request
// for another offer, a key hash of the wrong length for its chain, a request
// whose wait is over, one that claims a longer wait than the offer allows,
// and any request once the offer has ended. It reads no chain.
func CheckRequest(o Offer, r Request, now time.Time) error {
	id, err := o.ID()
	if err != nil {
		return err
	}
	if err := r.check(); err != nil {
		return err
	}
	if r.OfferID != id {
		return refuse("the request answers offer %s, this is %s", r.OfferID, id)
	}
	if g, w := keyHashLen(o.Gives.Chain), keyHashLen(o.Wants.Chain); len(r.ClaimKeyHash) != g || len(r.RefundKeyHash) != w {
		return refuse("key hashes of %d and %d bytes, want %d on %s and %d on %s",
			len(r.ClaimKeyHash), len(r.RefundKeyHash), g, o.Gives.Chain, w, o.Wants.Chain)
	}
	at := now.Unix()
	if at > r.AnswerBy {
		return refuse("the taker's wait ended at %d", r.AnswerBy)
	}
	// A taker sets answer_by to its sending time plus the offer's
	// answer_seconds. One further ahead would let a maker lock for a taker
	// that has left.
	if r.AnswerBy > at+o.AnswerSeconds+int64(ClockTolerance/time.Second) {
		return refuse("answer_by %d is more than %d seconds ahead", r.AnswerBy, o.AnswerSeconds)
	}
	if at > o.Expires {
		return refuse("the offer ended at %d", o.Expires)
	}
	return nil
}

// CheckTerms is the taker's check of the terms a maker answered with, against
// its own copies of the offer and of its request, before it stores anything:
// the two locks hold the offer's chains, networks and amounts, and the
// taker's two key hashes are the ones it sent. It reads no chain and proves
// nothing about one; the taker still compares each contract with its node.
func CheckTerms(o Offer, r Request, t Terms) error {
	if err := t.check(); err != nil {
		return err
	}
	id, err := o.ID()
	if err != nil {
		return err
	}
	// The request is held to its own ranges here too: this check reads no
	// time, so nothing else would refuse an answer_by out of range.
	if err := r.check(); err != nil {
		return err
	}
	if r.OfferID != id {
		return refuse("the request answers offer %s, this is %s", r.OfferID, id)
	}
	if t.Initiator.Side != o.Gives {
		return refuse("the initiator's lock is %+v, the offer gives %+v", t.Initiator.Side, o.Gives)
	}
	if t.Responder.Side != o.Wants {
		return refuse("the responder's lock is %+v, the offer wants %+v", t.Responder.Side, o.Wants)
	}
	if !bytes.Equal(t.Initiator.ClaimKeyHash, r.ClaimKeyHash) {
		return refuse("the claim key hash of the initiator's lock is not the request's")
	}
	if !bytes.Equal(t.Responder.RefundKeyHash, r.RefundKeyHash) {
		return refuse("the refund key hash of the responder's lock is not the request's")
	}
	return nil
}

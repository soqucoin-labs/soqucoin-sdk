// Package rpc provides a JSON-RPC client for soqucoind.
//
// This client supports the subset of RPC methods needed for wallet operations:
//   - sendrawtransaction: Broadcast signed transactions
//   - gettxout: Verify UTXO existence before signing (Defense 11)
//   - getblockcount: Get current chain tip height
//   - estimatesmartfee: Get fee rate estimation
//   - decoderawtransaction: Parse raw TX hex
//   - getblock/getblockhash: Block data retrieval
//
// Authentication uses HTTP Basic Auth with the RPC credentials from soqucoin.conf.
//
// IMPORTANT: All production Soqucoin nodes run with disablewallet=1.
// Wallet RPCs (listunspent, getbalance, etc.) are NOT available.
// Use the ElectrumX client (electrumx package) for UTXO queries instead.
//
// Copyright (c) 2025-2026 Soqucoin Labs Inc. MIT License.
package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/internal/logutil"
	"github.com/soqucoin-labs/soqucoin-sdk/internal/loopback"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// Client is a JSON-RPC client for soqucoind.
type Client struct {
	// Network is the chain the node is expected to serve. It supplies the
	// chain's coinbase maturity to VerifyAndFilterUTXOs, and RequireSynced
	// refuses a node whose getblockchaininfo "chain" differs from its ChainID
	// (ErrWrongChain), so a stagenet URL in a mainnet deployment fails closed
	// instead of quietly applying the wrong rules. The zero value means
	// types.Mainnet without the chain check.
	Network types.Network

	// AllowRemote permits a node URL whose host is not loopback. Until it is
	// set, every call to such a URL returns ErrRemoteNode before anything is
	// sent. Each request carries the RPC password in a Basic Auth header, so
	// a URL copied from another deployment or mistyped would hand the
	// password to whichever host it names and would take that host's word
	// on the chain. Set it when the node is elsewhere on purpose, with an
	// https:// URL (the certificate is verified against the system roots) or
	// a tunnel that ends on this machine. AllowRemote does not permit
	// plaintext: with it set, a non-loopback URL whose scheme is not https
	// returns ErrPlaintextRemote, since the password would cross the network
	// in the clear; so a remote node is reached over https:// or not at all.
	// Loopback is the name "localhost" or an IP literal in 127.0.0.0/8 or
	// ::1 (a dotted quad or a bracketed IPv6 address), read from the URL;
	// no name is resolved and no other spelling of a loopback address counts.
	AllowRemote bool

	url      string
	host     string
	scheme   string
	remote   bool
	user     string
	password string
	client   *http.Client
	log      *slog.Logger
}

// NewClient creates a new soqucoind RPC client.
//
// Parameters:
//   - url: Full URL including port (e.g., "http://127.0.0.1:33389" on mainnet)
//   - user: RPC username from soqucoin.conf
//   - password: RPC password from soqucoin.conf
//   - logger: where the client reports skipped inputs; nil discards
//
// Set Network afterwards for any chain other than mainnet, and AllowRemote,
// with an https:// URL, for a node that is not on this machine:
//
//	c := rpc.NewClient(url, user, password, logger)
//	c.Network = types.Stagenet
//
// Every method that reaches the node takes a context.Context first. The
// request is bound to it, so cancelling the context ends the exchange; the
// per-request timeout (SetTimeout, 30 s by default) remains the backstop for
// a context without a deadline. A context that ends during Broadcast is a
// lost reply and is reported as ErrUnknownOutcome, never as a rejection.
func NewClient(url, user, password string, logger *slog.Logger) *Client {
	host, loopback := hostOf(url)
	return &Client{
		log:      logutil.Or(logger),
		url:      url,
		host:     host,
		scheme:   schemeOf(url),
		remote:   host != "" && !loopback,
		user:     user,
		password: password,
		client: &http.Client{
			Timeout: 30 * time.Second,
			// A node never redirects. Following one would let a listener on
			// the loopback address send the client, and its trust in the
			// reply, to another host with AllowRemote unset.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// hostOf returns the host named in rawURL and whether it is loopback: the
// name "localhost" or an IP literal in 127.0.0.0/8 or ::1. Any other name is
// not loopback even if it resolves to this machine; the guard reads the URL
// and resolves nothing. A URL that does not parse, or names no host, returns
// "" and is left to fail in the request itself with that error.
func hostOf(rawURL string) (host string, isLoopback bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", false
	}
	host = u.Hostname()
	return host, loopback.Host(host)
}

// schemeOf returns the scheme of rawURL, or "" for a URL that does not parse.
// url.Parse returns the scheme in lower case, so "HTTPS://" compares equal to
// "https"; TestSchemeAndHostCombinations pins that.
func schemeOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Scheme
}

// rpcRequest is a JSON-RPC 1.0 request.
type rpcRequest struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      int           `json:"id"`
	Method  string        `json:"method"`
	Params  []interface{} `json:"params"`
}

// rpcResponse is a JSON-RPC 1.0 response.
type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *Error          `json:"error"`
	ID     int             `json:"id"`
}

// Error kinds. Every error this package returns wraps exactly one of these,
// so a caller decides what to do with errors.Is and never by string matching:
//
//	ErrTransient      retry later; the node was unreachable, warming up, or
//	                  still syncing. Nothing about the request was wrong.
//	ErrPermanent      do not retry; the request was rejected (bad parameter,
//	                  transaction refused by consensus or policy).
//	ErrUnknownOutcome the request MAY have taken effect. Only broadcast can
//	                  produce this: the transaction was written to the node
//	                  and the reply was lost. A caller that treats this as
//	                  "failed" and rebuilds pays twice.
//	ErrAlreadyInChain the transaction is already mined. For a broadcast that
//	                  is success, not failure.
//	ErrUnauthorized   the node, or a proxy in front of it, answered 401 or 403
//	                  before any handler ran: the credentials or the allowlist
//	                  are wrong. Nothing reached the node's RPC layer, so
//	                  nothing took effect, and nothing will until the
//	                  deployment is fixed. Neither transient nor permanent: a
//	                  withdrawal must not be failed for it, and the breaker
//	                  counts it.
//	ErrTxIDMismatch   the node ACCEPTED the transaction but under a txid other
//	                  than the one the caller computed. The payment is in the
//	                  mempool; the caller's serialization or hashing disagrees
//	                  with the node's. Neither permanent (the inputs are
//	                  spent) nor retryable (once mined, the node reports the
//	                  same bytes as already in chain and the disagreement is
//	                  hidden): stop, hold the inputs, investigate.
var (
	ErrTransient      = errors.New("rpc: transient failure, retry later")
	ErrPermanent      = errors.New("rpc: request rejected")
	ErrUnknownOutcome = errors.New("rpc: outcome unknown, the request may have taken effect")
	ErrAlreadyInChain = errors.New("rpc: transaction already in chain")
	ErrNodeSyncing    = fmt.Errorf("%w: node is in initial block download or behind its headers", ErrTransient)
	ErrWrongChain     = fmt.Errorf("%w: node serves a different chain than Client.Network", ErrPermanent)
	ErrRemoteNode     = fmt.Errorf("%w: node URL is not loopback and Client.AllowRemote is not set (a remote node takes AllowRemote and an https:// URL)", ErrPermanent)
	// ErrPlaintextRemote is returned, with nothing sent, for a node URL whose
	// host is not loopback and whose scheme is not https once AllowRemote is
	// set (without it the same URL returns ErrRemoteNode): the RPC password
	// would cross the network in the clear. Use https:// to a TLS terminator
	// or a tunnel that ends on this machine.
	ErrPlaintextRemote = fmt.Errorf("%w: node URL is not loopback and not https; the RPC password would cross the network in plaintext", ErrPermanent)
	ErrTxIDMismatch    = errors.New("rpc: node accepted the transaction under a different txid")
	ErrUnauthorized    = errors.New("rpc: the node refused the credentials")
)

// Node error codes this package interprets (src/rpc/protocol.h in the node).
const (
	CodeInvalidAddressOrKey       = -5
	CodeInvalidParameter          = -8
	CodeClientInInitialDownload   = -10
	CodeVerifyError               = -25
	CodeVerifyRejected            = -26
	CodeTransactionAlreadyInChain = -27
	CodeInWarmup                  = -28
)

// Error is a JSON-RPC error returned by the node, exported so callers can
// read the code with errors.As. It also reports the kind it belongs to
// through errors.Is (see the kinds above).
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("RPC error %d: %s", e.Code, e.Message)
}

// Is classifies the node's error code into a kind.
func (e *Error) Is(target error) bool {
	switch target {
	case ErrTransient:
		return e.Code == CodeInWarmup || e.Code == CodeClientInInitialDownload
	case ErrAlreadyInChain:
		return e.Code == CodeTransactionAlreadyInChain
	case ErrPermanent:
		return e.Code != CodeInWarmup && e.Code != CodeClientInInitialDownload &&
			e.Code != CodeTransactionAlreadyInChain
	}
	return false
}

// transportError is a failure to complete the HTTP exchange. Before the
// request was written it is transient; a broadcast whose reply was lost is
// reported by Broadcast as ErrUnknownOutcome instead.
type transportError struct {
	err error
}

func (e *transportError) Error() string { return e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }
func (e *transportError) Is(target error) bool {
	return target == ErrTransient
}

// SetTimeout replaces the per-request HTTP timeout (default 30 s).
func (c *Client) SetTimeout(d time.Duration) { c.client.Timeout = d }

// Call sends a JSON-RPC request and returns the raw result. For a URL whose
// host is not loopback it returns, with nothing sent, ErrRemoteNode unless
// AllowRemote is set, then ErrPlaintextRemote unless the scheme is https.
func (c *Client) Call(ctx context.Context, method string, params ...interface{}) (json.RawMessage, error) {
	if c.remote && !c.AllowRemote {
		return nil, fmt.Errorf("%w: host %q", ErrRemoteNode, c.host)
	}
	if c.remote && c.scheme != "https" {
		return nil, fmt.Errorf("%w: scheme %q, host %q", ErrPlaintextRemote, c.scheme, c.host)
	}
	if params == nil {
		params = []interface{}{}
	}

	req := rpcRequest{
		JSONRPC: "1.0",
		ID:      1,
		Method:  method,
		Params:  params,
	}

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", c.url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	httpReq.SetBasicAuth(c.user, c.password)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return nil, &transportError{err: fmt.Errorf("send request: %w", err)}
	}
	defer resp.Body.Close()

	// The status is read before the body: the node answers a bad credential
	// or a host outside rpcallowip with an empty 401 or 403, and read as a
	// body that is not JSON it would be a lost reply, which at a broadcast is
	// an outcome the caller must treat as possibly taken effect.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("%w: status %d from %s", ErrUnauthorized, resp.StatusCode, c.host)
	}

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, &transportError{err: fmt.Errorf("read response: %w", err)}
	}

	var rpcResp rpcResponse
	if err := json.Unmarshal(respBody, &rpcResp); err != nil {
		// A body that is not JSON-RPC is a proxy or auth page, not the node.
		// Keep it short: this string travels into logs and alerts.
		return nil, &transportError{err: fmt.Errorf("parse response (status %d): %w; body: %.200s", resp.StatusCode, err, string(respBody))}
	}

	if rpcResp.Error != nil {
		return nil, rpcResp.Error
	}

	return rpcResp.Result, nil
}

// SendRawTransaction broadcasts a signed transaction to the network.
// Returns the transaction ID on success.
//
// A transport failure here is reported as ErrUnknownOutcome, not as a
// rejection: the node may have accepted and relayed the transaction before
// the reply was lost, and a caller that rebuilds with other inputs pays the
// recipient twice. Prefer Broadcast, which resolves that case against the
// node using the transaction id the builder already knows.
func (c *Client) SendRawTransaction(ctx context.Context, rawTxHex string) (string, error) {
	result, err := c.Call(ctx, "sendrawtransaction", rawTxHex)
	if err != nil {
		var te *transportError
		if errors.As(err, &te) {
			return "", fmt.Errorf("sendrawtransaction: %w: %w", ErrUnknownOutcome, err)
		}
		return "", fmt.Errorf("sendrawtransaction: %w", err)
	}

	var txid string
	if err := json.Unmarshal(result, &txid); err != nil {
		return "", fmt.Errorf("parse txid: %w", err)
	}
	return txid, nil
}

// Broadcast sends a signed transaction whose id the caller has already
// computed (tx.Transaction.TxID) and returns only once the outcome is known.
//
//   - Accepted, or already in the mempool: returns txid, nil.
//   - Already mined (node code -27): returns txid, nil. Re-sending the same
//     bytes is idempotent; this is the normal reply to a retried broadcast.
//   - Rejected by the node: returns the node's error (ErrPermanent).
//   - Reply lost: the node is asked whether it knows txid (getrawtransaction,
//     then gettxout on output 0). Found means accepted. Not found is still
//     not proof of rejection, so ErrUnknownOutcome is returned and the caller
//     must retry THIS transaction, never build another one for the same
//     withdrawal.
//
// The node's txid must equal the caller's. When it does not, the node has
// already accepted the transaction, so the result is ErrTxIDMismatch carrying
// the node's txid, not ErrPermanent: the inputs are spent and nothing may be
// rebuilt on them.
func (c *Client) Broadcast(ctx context.Context, rawTxHex, txid string) (string, error) {
	if txid == "" {
		return "", fmt.Errorf("broadcast: %w: txid is required", ErrPermanent)
	}
	result, err := c.Call(ctx, "sendrawtransaction", rawTxHex)
	if err == nil {
		if string(result) == "null" {
			// The node answered with no txid at all. Nothing says the
			// transaction was refused, so it is treated as accepted under a
			// txid the caller cannot check, which is the hold a mismatch
			// gets; the message says what came back rather than quoting an
			// empty txid as the one the node accepted.
			return "", fmt.Errorf("broadcast: %w: node returned no txid (a null result) for a transaction the caller computed as %s", ErrTxIDMismatch, txid)
		}
		var got string
		if err := json.Unmarshal(result, &got); err != nil {
			return "", fmt.Errorf("broadcast: parse txid: %w", err)
		}
		if got != txid {
			return got, fmt.Errorf("broadcast: %w: node returned txid %s for a transaction the caller computed as %s", ErrTxIDMismatch, got, txid)
		}
		return txid, nil
	}
	if errors.Is(err, ErrAlreadyInChain) {
		return txid, nil
	}
	var te *transportError
	if !errors.As(err, &te) {
		return "", fmt.Errorf("broadcast: %w", err)
	}
	// Reply lost. Resolve against the node before reporting anything. When the
	// context has ended the lookup ends with it and the outcome stays unknown;
	// the caller keeps the bytes and sends them again (withdraw.Engine.Recover).
	known, lookupErr := c.KnowsTransaction(ctx, txid)
	if lookupErr == nil && known {
		return txid, nil
	}
	return "", fmt.Errorf("broadcast of %s: %w: %w", txid, ErrUnknownOutcome, err)
}

// KnowsTransaction reports whether the node has txid in its mempool or chain.
// Without -txindex the node may not find a mined transaction whose outputs
// are all spent. Call RequireSynced first when a false answer will be acted
// on, as withdraw.RPCChain does.
func (c *Client) KnowsTransaction(ctx context.Context, txid string) (bool, error) {
	if _, err := c.Call(ctx, "getrawtransaction", txid); err == nil {
		return true, nil
	} else if errors.Is(err, ErrTransient) {
		return false, err
	}
	// Without -txindex the node finds a mined transaction through the coin
	// record of its outputs. Once every output is spent the node may not find it.
	// gettxout on output 0 is the last cheap check before "unknown".
	out, err := c.GetTxOut(ctx, txid, 0, true)
	if err != nil {
		return false, err
	}
	return out != nil, nil
}

// MempoolEntry is what the node's mempool holds of one transaction: its
// virtual size and fees, and the same counted with its descendants in the
// mempool (getmempoolentry, src/rpc/blockchain.cpp entryToJSON). Sizes are
// virtual bytes and fees shors. ModifiedFee and DescendantFees include a
// prioritisetransaction delta; the node compares them when it decides a
// replacement.
type MempoolEntry struct {
	Size            int64
	Fee             int64
	ModifiedFee     int64
	DescendantCount int64
	DescendantSize  int64
	DescendantFees  int64
}

// GetMempoolEntry returns the mempool's entry for txid, or nil when the
// mempool does not hold the transaction (the node's code -5). A nil entry
// says nothing about the chain: a mined transaction is not in the mempool.
func (c *Client) GetMempoolEntry(ctx context.Context, txid string) (*MempoolEntry, error) {
	result, err := c.Call(ctx, "getmempoolentry", txid)
	var rpcErr *Error
	if errors.As(err, &rpcErr) && rpcErr.Code == CodeInvalidAddressOrKey {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("getmempoolentry: %w", err)
	}
	e, _, err := parseMempoolEntry(result)
	if err != nil {
		return nil, fmt.Errorf("parse getmempoolentry: %w", err)
	}
	return e, nil
}

// parseMempoolEntry reads one entry as getmempoolentry and getrawmempool
// print it, and the ids of its parents in the mempool ("depends").
func parseMempoolEntry(result json.RawMessage) (*MempoolEntry, []string, error) {
	var raw struct {
		Size            *int64      `json:"size"`
		Fee             json.Number `json:"fee"`
		ModifiedFee     json.Number `json:"modifiedfee"`
		DescendantCount *int64      `json:"descendantcount"`
		DescendantSize  *int64      `json:"descendantsize"`
		DescendantFees  *int64      `json:"descendantfees"`
		Depends         []string    `json:"depends"`
	}
	if err := json.Unmarshal(result, &raw); err != nil {
		return nil, nil, err
	}
	if raw.Size == nil || raw.DescendantCount == nil || raw.DescendantSize == nil || raw.DescendantFees == nil {
		return nil, nil, fmt.Errorf("%w: a size, count or fee is missing", types.ErrAmountFormat)
	}
	fee, err := types.ParseSOQ(raw.Fee.String())
	if err != nil {
		return nil, nil, fmt.Errorf("fee: %w", err)
	}
	// prioritisetransaction can take a delta below zero, and the node prints
	// fee + delta without a floor.
	modifiedText, negative := strings.CutPrefix(raw.ModifiedFee.String(), "-")
	modified, err := types.ParseSOQ(modifiedText)
	if negative {
		modified = -modified
	}
	if err != nil {
		return nil, nil, fmt.Errorf("modifiedfee: %w", err)
	}
	return &MempoolEntry{Size: *raw.Size, Fee: fee, ModifiedFee: modified,
		DescendantCount: *raw.DescendantCount, DescendantSize: *raw.DescendantSize, DescendantFees: *raw.DescendantFees}, raw.Depends, nil
}

// MempoolSpend is a transaction of the node's mempool that spends an output:
// its id, its bytes in hexadecimal and its mempool entry.
type MempoolSpend struct {
	TxID  string
	Hex   string
	Entry MempoolEntry
}

// MempoolSpender returns the transaction of the node's mempool that spends
// txid:vout, an output a block holds, or nil when no transaction it reads
// spends it. The node keeps no index of the outputs its mempool spends, so
// MempoolSpender reads every entry of getrawmempool and asks
// getrawtransaction only for those of a virtual size from minSize to maxSize
// with no parent in the mempool, in the order of their ids. An entry that
// leaves the mempool between the two reads is passed over.
func (c *Client) MempoolSpender(ctx context.Context, txid string, vout uint32, minSize, maxSize int64) (*MempoolSpend, error) {
	result, err := c.Call(ctx, "getrawmempool", true)
	if err != nil {
		return nil, fmt.Errorf("getrawmempool: %w", err)
	}
	var pool map[string]json.RawMessage
	if err := json.Unmarshal(result, &pool); err != nil {
		return nil, fmt.Errorf("parse getrawmempool: %w", err)
	}
	ids := make([]string, 0, len(pool))
	for id := range pool {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		entry, depends, err := parseMempoolEntry(pool[id])
		if err != nil {
			return nil, fmt.Errorf("parse getrawmempool entry %s: %w", id, err)
		}
		if entry.Size < minSize || entry.Size > maxSize || len(depends) > 0 {
			continue
		}
		raw, err := c.Call(ctx, "getrawtransaction", id, 1)
		var rpcErr *Error
		if errors.As(err, &rpcErr) && rpcErr.Code == CodeInvalidAddressOrKey {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("getrawtransaction %s: %w", id, err)
		}
		var decoded struct {
			Hex string `json:"hex"`
			Vin []struct {
				TxID string `json:"txid"`
				Vout uint32 `json:"vout"`
			} `json:"vin"`
		}
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return nil, fmt.Errorf("parse getrawtransaction %s: %w", id, err)
		}
		for _, in := range decoded.Vin {
			if strings.EqualFold(in.TxID, txid) && in.Vout == vout {
				return &MempoolSpend{TxID: id, Hex: decoded.Hex, Entry: *entry}, nil
			}
		}
	}
	return nil, nil
}

// GetTxOut queries the UTXO set for a specific output.
// Returns nil if the output is not in the node's UTXO set.
//
// This is Defense 11: gettxout pre-verification catches stale UTXOs
// BEFORE signing. A nil result means "spent" ONLY on a node that has caught
// up; a node in initial block download or behind its headers has not seen
// recent outputs yet. Call RequireSynced first, as VerifyAndFilterUTXOs does.
func (c *Client) GetTxOut(ctx context.Context, txid string, vout uint32, includeMempool bool) (*TxOut, error) {
	result, err := c.Call(ctx, "gettxout", txid, vout, includeMempool)
	if err != nil {
		return nil, fmt.Errorf("gettxout: %w", err)
	}

	// null result means the output is spent
	if string(result) == "null" {
		return nil, nil
	}

	var txout TxOut
	if err := json.Unmarshal(result, &txout); err != nil {
		return nil, fmt.Errorf("parse gettxout: %w", err)
	}
	return &txout, nil
}

// TxOut represents a gettxout response.
type TxOut struct {
	BestBlock     string `json:"bestblock"`
	Confirmations int64  `json:"confirmations"`
	// Value is the output value in shors, converted exactly from the decimal
	// SOQ figure the node prints (types.ParseSOQ). Through v0.3.5 this field
	// held that figure as a float64, exact only to 2^53 shors.
	Value        int64        `json:"-"`
	ScriptPubKey ScriptPubKey `json:"scriptPubKey"`
	Coinbase     bool         `json:"coinbase"`
	AssetType    uint8        `json:"assettype"` // RC7+: 0=SOQ, 1=USDSOQ
}

// UnmarshalJSON reads the node's decimal "value" into Value as shors. A reply
// without a value, or with one that is not the node's decimal form, is an
// error rather than a zero.
func (o *TxOut) UnmarshalJSON(b []byte) error {
	type plain TxOut
	aux := struct {
		*plain
		Value json.Number `json:"value"`
	}{plain: (*plain)(o)}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	v, err := types.ParseSOQ(aux.Value.String())
	if err != nil {
		return fmt.Errorf("gettxout value: %w", err)
	}
	o.Value = v
	return nil
}

// ScriptPubKey contains the output script details.
type ScriptPubKey struct {
	ASM     string `json:"asm"`
	Hex     string `json:"hex"`
	Type    string `json:"type"`
	Address string `json:"address,omitempty"`
}

// TxConfirmations returns the confirmations of the transaction txid and the
// best block they were counted at: the pair gettxout gives for an unspent
// output, for a transaction whose outputs may all be spent, such as the sweep
// of a deposit. Ask deposit.Tiers.HoldFinal with that best block, from a
// reading taken after this call, before the count decides anything. That
// reading lists every branch the node held while it counted. The node needs
// txindex=1 to be sure of finding a mined transaction whose outputs are all
// spent, or one in a block off its active chain. Without it the node may not
// find one, and the method then returns the node's error.
//
// No one call of the node gives the pair. It reads the best block and its
// height in one answer, then the header of the block that holds the
// transaction. Unless the node reports that block off its active chain, it
// walks back from the best block by the previous-block links of the headers
// to the height of that block. A block's height and the block before it never
// change, so a tip the node moves to and back between two calls does not
// reach the result. The count, the difference of the two heights plus one,
// stands only when the walk ends at the transaction's block. It returns 0 and
// no best block, which HoldFinal holds, when the transaction is in the
// mempool or the node reports its block off the active chain. It does the
// same when the walk ends at another block. Ask again on the next pass. The
// walk reads one header for each height above the transaction's block up to
// the best block, so a count of 289 costs 291 calls of the node. A block the
// node reports off its active chain costs three.
func (c *Client) TxConfirmations(ctx context.Context, txid string) (confirmations int64, bestBlock string, err error) {
	result, err := c.Call(ctx, "getrawtransaction", txid, true)
	if err != nil {
		return 0, "", fmt.Errorf("getrawtransaction: %w", err)
	}
	var tx struct {
		BlockHash string `json:"blockhash"`
	}
	if err := json.Unmarshal(result, &tx); err != nil {
		return 0, "", fmt.Errorf("parse getrawtransaction: %w", err)
	}
	if tx.BlockHash == "" {
		return 0, "", nil // in the mempool, in no block yet
	}
	info, err := c.GetBlockchainInfo(ctx)
	if err != nil {
		return 0, "", err
	}
	height, _, offChain, err := c.blockHeader(ctx, tx.BlockHash)
	if err != nil {
		return 0, "", err
	}
	if offChain {
		return 0, "", nil // the node reports the block off its active chain
	}
	hash := info.BestBlockHash
	for h := info.Blocks; h > height; h-- {
		if _, hash, _, err = c.blockHeader(ctx, hash); err != nil {
			return 0, "", err
		}
	}
	if hash != tx.BlockHash {
		return 0, "", nil // off the chain of the best block
	}
	return info.Blocks - height + 1, info.BestBlockHash, nil
}

// blockHeader returns the height of the block with this hash and the hash of
// the block before it, empty for the genesis block. Neither changes once the
// node holds the header, whatever its tip. offChain is true when the node
// prints a count of -1 with the header: the block was off its active chain
// when it answered. A header with no count leaves it false.
func (c *Client) blockHeader(ctx context.Context, hash string) (height int64, prev string, offChain bool, err error) {
	result, err := c.Call(ctx, "getblockheader", hash, true)
	if err != nil {
		return 0, "", false, fmt.Errorf("getblockheader: %w", err)
	}
	var header struct {
		Height        *int64 `json:"height"`
		Prev          string `json:"previousblockhash"`
		Confirmations int64  `json:"confirmations"`
	}
	if err := json.Unmarshal(result, &header); err != nil {
		return 0, "", false, fmt.Errorf("parse getblockheader: %w", err)
	}
	if header.Height == nil {
		return 0, "", false, fmt.Errorf("getblockheader %s: the node reports no height", hash)
	}
	return *header.Height, header.Prev, header.Confirmations < 0, nil
}

// GetBlockCount returns the current chain tip height.
func (c *Client) GetBlockCount(ctx context.Context) (int64, error) {
	result, err := c.Call(ctx, "getblockcount")
	if err != nil {
		return 0, fmt.Errorf("getblockcount: %w", err)
	}

	var height int64
	if err := json.Unmarshal(result, &height); err != nil {
		return 0, fmt.Errorf("parse height: %w", err)
	}
	return height, nil
}

// FeeEstimate is the result of FeeRateShorsPerVB.
type FeeEstimate struct {
	// Rate is the fee rate to build with, in shors per virtual byte, always
	// within [types.RecommendedFeeRate, tx.MaxFeeRateShorsPerVB].
	Rate int64
	// NodeRate is the node's estimate in shors per virtual byte, rounded up,
	// before the clamp; 0 when the node had none.
	NodeRate int64
	// Blocks is the confirmation target the node's estimate was found at; 0
	// when it had none.
	Blocks int
	// Fallback is set when the node had no estimate. Rate is then
	// types.RecommendedFeeRate.
	Fallback bool
	// Clamped is set when NodeRate lay outside the range. Rate is then the
	// nearer bound.
	Clamped bool
}

// FeeRateShorsPerVB asks the node for a fee estimate at confTarget and
// returns a rate the builders accept: the node's figure (SOQ per kilobyte)
// converted to shors per virtual byte, rounded up, and clamped to
// [types.RecommendedFeeRate, tx.MaxFeeRateShorsPerVB]. The floor is the
// miner's default inclusion rate, so no estimate lowers a withdrawal below
// what a default miner mines; the ceiling is the builders' own cap, so no
// estimate produces a transaction they refuse.
//
// A node that has not observed enough transactions reports a negative fee
// rate (estimatesmartfee in src/rpc/mining.cpp returns -1 for a zero
// estimate, otherwise ValueFromAmount of the rate per kilobyte). Rate is then
// the floor and Fallback is set; log it, since a node that never has an
// estimate is not seeing the mempool. An error is the node's (ErrTransient or
// ErrPermanent) or a reply without a numeric fee rate (types.ErrAmountFormat).
func (c *Client) FeeRateShorsPerVB(ctx context.Context, confTarget int) (FeeEstimate, error) {
	floor, ceiling := types.RecommendedFeeRate, tx.MaxFeeRateShorsPerVB
	if ceiling < floor {
		return FeeEstimate{}, fmt.Errorf("%w: tx.MaxFeeRateShorsPerVB %d is below types.RecommendedFeeRate %d", ErrPermanent, ceiling, floor)
	}
	result, err := c.Call(ctx, "estimatesmartfee", confTarget)
	if err != nil {
		return FeeEstimate{}, fmt.Errorf("estimatesmartfee: %w", err)
	}
	var resp struct {
		FeeRate json.Number `json:"feerate"`
		Blocks  int         `json:"blocks"`
	}
	if err := json.Unmarshal(result, &resp); err != nil {
		return FeeEstimate{}, fmt.Errorf("parse fee estimate: %w: %v", types.ErrAmountFormat, err)
	}
	if strings.HasPrefix(resp.FeeRate.String(), "-") {
		return FeeEstimate{Rate: floor, Fallback: true}, nil
	}
	perKB, err := types.ParseSOQ(resp.FeeRate.String())
	if err != nil {
		return FeeEstimate{}, fmt.Errorf("parse fee estimate: %w", err)
	}
	est := FeeEstimate{NodeRate: perKB / 1000, Blocks: resp.Blocks}
	if perKB%1000 != 0 {
		est.NodeRate++
	}
	switch {
	case est.NodeRate < floor:
		est.Rate, est.Clamped = floor, true
	case est.NodeRate > ceiling:
		est.Rate, est.Clamped = ceiling, true
	default:
		est.Rate = est.NodeRate
	}
	return est, nil
}

// EstimateSmartFee returns the estimated fee rate in SOQ/kB for a target
// number of confirmation blocks.
//
// Deprecated: use FeeRateShorsPerVB, which returns the unit the builders
// take, clamps to their range and reports the fallback. This method returns
// 0.01 SOQ/kB without saying so when the node has no estimate.
func (c *Client) EstimateSmartFee(ctx context.Context, confTarget int) (float64, error) {
	result, err := c.Call(ctx, "estimatesmartfee", confTarget)
	if err != nil {
		return 0, fmt.Errorf("estimatesmartfee: %w", err)
	}

	var resp struct {
		FeeRate float64  `json:"feerate"`
		Errors  []string `json:"errors,omitempty"`
	}
	if err := json.Unmarshal(result, &resp); err != nil {
		return 0, fmt.Errorf("parse fee estimate: %w", err)
	}

	if resp.FeeRate <= 0 {
		// Fallback: 0.01 SOQ/kB (generous for Soqucoin)
		return 0.01, nil
	}
	return resp.FeeRate, nil
}

// DecodeRawTransaction parses a raw transaction hex string.
func (c *Client) DecodeRawTransaction(ctx context.Context, rawTxHex string) (json.RawMessage, error) {
	result, err := c.Call(ctx, "decoderawtransaction", rawTxHex)
	if err != nil {
		return nil, fmt.Errorf("decoderawtransaction: %w", err)
	}
	return result, nil
}

// GetBlockHash returns the block hash for a given height.
func (c *Client) GetBlockHash(ctx context.Context, height int64) (string, error) {
	result, err := c.Call(ctx, "getblockhash", height)
	if err != nil {
		return "", fmt.Errorf("getblockhash: %w", err)
	}

	var hash string
	if err := json.Unmarshal(result, &hash); err != nil {
		return "", fmt.Errorf("parse blockhash: %w", err)
	}
	return hash, nil
}

// GetNetworkHashPS returns the node's estimate of the network's hashes per
// second over the last blocks blocks (getnetworkhashps). A reply that is not a
// number, or a negative one, is an error: null read into a float would be
// zero, and zero is an answer the node can give.
func (c *Client) GetNetworkHashPS(ctx context.Context, blocks int) (float64, error) {
	result, err := c.Call(ctx, "getnetworkhashps", blocks)
	if err != nil {
		return 0, fmt.Errorf("getnetworkhashps: %w", err)
	}
	var rate *float64
	if err := json.Unmarshal(result, &rate); err != nil {
		return 0, fmt.Errorf("parse getnetworkhashps: %w", err)
	}
	if rate == nil || *rate < 0 {
		return 0, fmt.Errorf("getnetworkhashps %d: the node reports no rate (%s)", blocks, result)
	}
	return *rate, nil
}

// ChainTipActive is the status getchaintips gives the tip of the active chain.
const ChainTipActive = "active"

// ChainTip is one entry of getchaintips: the tip of the active chain, or of a
// branch the node holds headers for. BranchLen is the number of blocks from
// the tip back to the active chain, 0 for the active tip, so the last block
// the branch shares with the active chain is at Height - BranchLen.
//
// Status is the node's word on the tip alone: "active", or for a branch
// "valid-fork" (fully validated, so active once), "valid-headers" (its blocks
// are held and were never validated), "headers-only" (not all of its blocks
// are held) or "invalid" (the tip, or a block below it, failed validation).
// It says nothing certain of the blocks below the tip: one header added on
// top of a branch changes the status the whole branch is listed under.
type ChainTip struct {
	Height    int64
	Hash      string
	BranchLen int64
	Status    string
}

// GetChainTips returns every chain tip the node knows (getchaintips). A reply
// with an entry that lacks a member or carries a negative height or length,
// or without exactly one active tip, is an error: read as it stands, a
// missing height would be 0 and a missing list would be a chain with no
// branches.
func (c *Client) GetChainTips(ctx context.Context) ([]ChainTip, error) {
	result, err := c.Call(ctx, "getchaintips")
	if err != nil {
		return nil, fmt.Errorf("getchaintips: %w", err)
	}
	var printed []struct {
		Height    *int64  `json:"height"`
		Hash      *string `json:"hash"`
		BranchLen *int64  `json:"branchlen"`
		Status    *string `json:"status"`
	}
	if err := json.Unmarshal(result, &printed); err != nil {
		return nil, fmt.Errorf("parse getchaintips: %w", err)
	}
	tips := make([]ChainTip, 0, len(printed))
	active := 0
	for i, p := range printed {
		if p.Height == nil || p.Hash == nil || p.BranchLen == nil || p.Status == nil || *p.Height < 0 || *p.BranchLen < 0 {
			return nil, fmt.Errorf("getchaintips: entry %d lacks a member or carries a negative height or length", i)
		}
		if *p.Status == ChainTipActive {
			active++
		}
		tips = append(tips, ChainTip{Height: *p.Height, Hash: *p.Hash, BranchLen: *p.BranchLen, Status: *p.Status})
	}
	if active != 1 {
		return nil, fmt.Errorf("getchaintips: %d active tips among %d entries, want one", active, len(tips))
	}
	return tips, nil
}

// GetChainWork returns the total proof of work of the chain that ends at the
// block with this hash (the chainwork of getblockheader). The node gives it
// for every header it holds, on its active chain or not, and the node follows
// the valid chain with the most. A reply without the member, or with one that
// is not a positive hexadecimal number, is an error.
func (c *Client) GetChainWork(ctx context.Context, hash string) (*big.Int, error) {
	result, err := c.Call(ctx, "getblockheader", hash, true)
	if err != nil {
		return nil, fmt.Errorf("getblockheader: %w", err)
	}
	var header struct {
		ChainWork *string `json:"chainwork"`
	}
	if err := json.Unmarshal(result, &header); err != nil {
		return nil, fmt.Errorf("parse getblockheader: %w", err)
	}
	if header.ChainWork == nil {
		return nil, fmt.Errorf("getblockheader %s: the node reports no chainwork", hash)
	}
	work, ok := new(big.Int).SetString(*header.ChainWork, 16)
	if !ok || work.Sign() <= 0 {
		return nil, fmt.Errorf("getblockheader %s: chainwork %q is not a positive hexadecimal number", hash, *header.ChainWork)
	}
	return work, nil
}

// GetBlock returns the full block data for a given hash.
// verbosity: 0=hex, 1=object, 2=object+tx details
func (c *Client) GetBlock(ctx context.Context, hash string, verbosity int) (json.RawMessage, error) {
	result, err := c.Call(ctx, "getblock", hash, verbosity)
	if err != nil {
		return nil, fmt.Errorf("getblock: %w", err)
	}
	return result, nil
}

// GetBlockchainInfo returns chain state info (chain name, blocks, headers, etc.)
func (c *Client) GetBlockchainInfo(ctx context.Context) (*BlockchainInfo, error) {
	result, err := c.Call(ctx, "getblockchaininfo")
	if err != nil {
		return nil, fmt.Errorf("getblockchaininfo: %w", err)
	}

	var info BlockchainInfo
	if err := json.Unmarshal(result, &info); err != nil {
		return nil, fmt.Errorf("parse blockchain info: %w", err)
	}
	return &info, nil
}

// BlockchainInfo contains chain state information.
type BlockchainInfo struct {
	Chain         string  `json:"chain"`
	Blocks        int64   `json:"blocks"`
	Headers       int64   `json:"headers"`
	BestBlockHash string  `json:"bestblockhash"`
	Difficulty    float64 `json:"difficulty"`
	MedianTime    int64   `json:"mediantime"`
	InitialSync   bool    `json:"initialblockdownload"`
	// ActivationHeights holds, by the node's name of each height-gated
	// deployment it reports, the first height the deployment is active at:
	// 0 from genesis, 2147483647 for a deployment with no height. Nil when
	// the node does not print the member as an object. A name whose height
	// the client cannot read is not in the map (ActivationHeights).
	ActivationHeights ActivationHeights `json:"activation_heights"`
}

// ActivationHeights are the heights of BlockchainInfo by deployment name.
type ActivationHeights map[string]int64

// UnmarshalJSON reads the node's object and returns no error: the same reply
// tells every caller of GetBlockchainInfo whether the node is synchronised,
// and no form of this member takes that answer away. A member that is no
// object reads as no member. A name is kept when its height is printed as an
// integer in digits alone that an int64 holds. It is left out when the height
// is null or anything else: a fraction, exponent form, a string, a number
// past int64. Read into an int64, null would be 0, the height of a deployment
// active from genesis; left out, the name is one the node does not report.
func (h *ActivationHeights) UnmarshalJSON(data []byte) error {
	var printed map[string]json.RawMessage
	if json.Unmarshal(data, &printed) != nil || printed == nil {
		*h = nil
		return nil
	}
	heights := make(ActivationHeights, len(printed))
	for name, raw := range printed {
		var height *int64
		if json.Unmarshal(raw, &height) != nil {
			continue
		}
		if height != nil {
			heights[name] = *height
		}
	}
	*h = heights
	return nil
}

// RequireSynced returns ErrNodeSyncing (a transient error) unless the node
// is out of initial block download and its block height has caught up with
// its header height. Until then the node's UTXO set is incomplete and a nil
// gettxout is not evidence of a spend.
//
// When Network is set it also returns ErrWrongChain (permanent) if the node
// reports a chain other than Network.ChainID. That is a deployment error, not
// a condition to wait out.
func (c *Client) RequireSynced(ctx context.Context) error {
	info, err := c.GetBlockchainInfo(ctx)
	if err != nil {
		return err
	}
	if err := checkChain(info, c.Network.ChainID); err != nil {
		return err
	}
	if info.InitialSync || info.Headers > info.Blocks {
		return fmt.Errorf("%w (blocks %d, headers %d, initialblockdownload %v)",
			ErrNodeSyncing, info.Blocks, info.Headers, info.InitialSync)
	}
	return nil
}

// RequireChain returns ErrWrongChain (permanent) unless the node reports
// chainID (a types.Network.ChainID) in getblockchaininfo. An empty chainID
// passes. deposit.Monitor calls it with its own Network so that its maturity
// rule and the node it asks are on the same chain even when Client.Network
// was left unset.
func (c *Client) RequireChain(ctx context.Context, chainID string) error {
	info, err := c.GetBlockchainInfo(ctx)
	if err != nil {
		return err
	}
	return checkChain(info, chainID)
}

func checkChain(info *BlockchainInfo, want string) error {
	if want != "" && info.Chain != want {
		return fmt.Errorf("%w: node reports %q, configured for %q", ErrWrongChain, info.Chain, want)
	}
	return nil
}

// network returns the chain parameters in force for this client: Network
// when set, otherwise mainnet. A hand-built Network without a maturity gets
// mainnet's, the largest, rather than zero, which would select every coinbase.
func (c *Client) network() types.Network {
	n := c.Network
	if n.ChainID == "" {
		return types.Mainnet
	}
	if n.CoinbaseMaturity <= 0 {
		n.CoinbaseMaturity = types.Mainnet.CoinbaseMaturity
	}
	return n
}

// VerifyUTXO checks if a UTXO exists on-chain using gettxout (Defense 11).
// Returns (exists, assetType, error). If exists is false, the UTXO is stale.
//
// This is the critical pre-signing check that prevents stale UTXO failures.
// Always call this for each UTXO before building a transaction.
func (c *Client) VerifyUTXO(ctx context.Context, txid string, vout uint32) (exists bool, assetType uint8, err error) {
	txout, err := c.GetTxOut(ctx, txid, vout, true)
	if err != nil {
		return false, 0, err
	}
	if txout == nil {
		return false, 0, nil // Spent
	}
	return true, txout.AssetType, nil
}

// VerifyAndFilterUTXOs runs Defense 11 on a slice of UTXOs, returning only
// those verified as still unspent on-chain.
//
// For each UTXO that fails verification:
//   - It's removed from the result
//   - The evictFn callback is called (if provided) to remove it from the cache
//
// This is the production-hardened pattern from soq-signer/signer.go.
func (c *Client) VerifyAndFilterUTXOs(
	ctx context.Context,
	utxos []types.UTXO,
	evictFn func(txid string, vout uint32),
	setAssetTypeFn func(txid string, vout uint32, assetType uint8),
) ([]types.UTXO, error) {
	if len(utxos) == 0 {
		return nil, nil
	}
	// Eviction is only sound on a node that has caught up: on a syncing node a
	// nil gettxout means "not seen yet", and evicting on it would drain the
	// cache of live outputs and stall withdrawals with "no spendable UTXOs".
	if err := c.RequireSynced(ctx); err != nil {
		return nil, err
	}

	var verified []types.UTXO

	for _, u := range utxos {
		txout, err := c.GetTxOut(ctx, u.TxID, u.Vout, true)
		if err != nil {
			return nil, fmt.Errorf("verify UTXO %s:%d: %w", u.TxID, u.Vout, err)
		}
		if txout == nil {
			c.log.Info("input skipped: not in the node's UTXO set", "txid", u.TxID, "vout", u.Vout)
			if evictFn != nil {
				evictFn(u.TxID, u.Vout)
			}
			continue
		}
		// An immature coinbase output is real but not yet spendable
		// (consensus: nCoinbaseMaturity of this client's Network). Keep it in
		// the cache, leave it out of this selection.
		if maturity := c.network().CoinbaseMaturity; txout.Coinbase && txout.Confirmations < maturity {
			c.log.Info("input skipped: immature coinbase", "txid", u.TxID, "vout", u.Vout,
				"confirmations", txout.Confirmations, "maturity", maturity)
			continue
		}

		// Stamp asset type from gettxout response
		if setAssetTypeFn != nil {
			setAssetTypeFn(u.TxID, u.Vout, txout.AssetType)
		}
		u.AssetType = txout.AssetType

		verified = append(verified, u)
	}

	return verified, nil
}

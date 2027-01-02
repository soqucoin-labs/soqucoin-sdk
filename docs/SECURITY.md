# Security Guide

How to use the Soqucoin SDK securely, and which protections are yours to provide
rather than ours.

Every code example here is compiled against this version of the SDK by
`scripts/check-docs.py`, which runs in CI. If anything below does not behave as
described, that is a bug worth reporting.

---

## Division of responsibility

The SDK is a transaction construction and signing library. It is not a custody
system. Knowing where its remit ends is the first step in integrating it safely.

**Provided by the SDK:**

| | |
|---|---|
| Signing algorithm | ML-DSA-44 (FIPS 204), via [Cloudflare CIRCL](https://github.com/cloudflare/circl); `keys.Manager.Sign` uses the hedged (randomized) variant, so two signatures of one digest differ and both verify |
| Keys encrypted at rest | AES-256-GCM, under a passphrase stretched by Argon2id or under a 32-byte key from your own key-management system |
| Network safety | Script derived per address; transactions mixing networks refused |
| Transport encryption to ElectrumX | Supported, opt-in. See [Network security](#network-security) |
| Consensus agreement | Serialization pinned to the node's own format vectors |

**Yours to provide:**

| | |
|---|---|
| Spend limits, rate limiting, approval workflow | The SDK enforces no policy on amounts or authorisation |
| Deposit crediting idempotency | See [the deposit example](../examples/exchange_deposit) for the pattern |
| Zeroing key material after use | Not reliably possible in pure Go. See [Memory hygiene](#memory-hygiene) |
| Transport to a `soqucoind` on another host | `rpc.Client` refuses a URL that is not loopback until `AllowRemote` is set, and refuses `http://` to such a host whether or not it is set. An `https://` URL is verified against the system roots; there is no private-CA or pinning option, so a private CA means a tunnel. See [Network security](#network-security) |

---

## Key storage

### Derive deposit keys, store hot-wallet keys

Deposit keys are derived, not stored. `keys.DeriveSeed(master, hrp, index)` and
`keys.FromSeed(hrp, seed)` produce the same key and address for the same master,
network and index on every run, so the master secret in your key-management
system and the index recorded with each user are the only recovery material. The
seed is the private key: hold the master with at least the care of a hot-wallet
key, and zero seeds after use (see [Memory hygiene](#memory-hygiene)). The network
prefix is part of the derivation, so one master yields different keys on mainnet
and stagenet and a production master that reaches a stagenet host yields stagenet
keys there, not keys that also spend mainnet funds. Regtest shares the `sq` prefix
with mainnet, so a regtest host gets no such separation. Give every test host its
own master all the same: the derivation limits what a leaked derived key is worth,
not what a leaked master is worth. `FromSeed` refuses the roughly 1 seed in 256 whose key the
node can never spend from (`keys.ErrInvalidPublicKey`); skip that index rather than
retrying with it.

`keys.Manager` is the hot-wallet store, for the few addresses that hold
operating funds.

### Use the keystore, not your own file format

`keys.Manager` stores keypairs encrypted with AES-256-GCM. The encryption key
comes from one of two places, and the file records which.

**A passphrase**, stretched by Argon2id. The passphrase is supplied at
construction and never written to the keystore.

```go
keystore := keys.NewManager("/var/lib/soq/keystore.enc", os.Getenv("SOQ_PASSPHRASE"))
if err := keystore.Load(); err != nil {
    return fmt.Errorf("load keystore: %w", err)
}
```

**A 32-byte key you already hold**, from Vault, an HSM or anything else that
unseals a key into the process at start. There is then no passphrase to prompt
for, type or leave in an environment variable, and the at-rest protection is
your key-management system's rather than Argon2id over a human secret.

```go
key, err := fetchKeyFromVault(ctx) // 32 bytes, keys.ExternalKeySize
if err != nil {
    return err
}
keystore, err := keys.NewManagerWithKey("/var/lib/soq/keystore.enc", key)
if err != nil {
    return fmt.Errorf("keystore: %w", err)
}
for i := range key {
    key[i] = 0 // the manager keeps its own copy
}
if err := keystore.Load(); err != nil {
    return fmt.Errorf("load keystore: %w", err)
}
```

A manager opens only keystores written under the key source it was built with.
Opening a passphrase keystore with an external key, or the reverse, is
`keys.ErrKDFMismatch` and says so, rather than a decryption failure that sends
you looking for a wrong passphrase.

Load before you save. `Save` writes the manager's keys over whatever is at the
path, so a manager that has not read that file does not know what it is
replacing. It refuses (`keys.ErrKeystoreUnread`) rather than replacing a
populated keystore with its own idea of the contents. Creating a keystore on a
path that does not exist yet, `LoadOrCreate`, and every save after either of
those are unaffected; what is refused is a process writing a keystore it never
opened. To replace one deliberately, remove the file or write to a new path.

`Load` refuses a missing file (`keys.ErrKeystoreMissing`): a mistyped path would
otherwise start a signer that hands out deposit addresses it can never spend from.
The first run, and only the first run, calls `LoadOrCreate`, which writes an empty
encrypted keystore at the path:

```go
if err := keystore.LoadOrCreate(); err != nil {
    return fmt.Errorf("create keystore: %w", err)
}
```

`*keys.Manager` satisfies `tx.Signer`, so it can be handed directly to
`tx.BuildAndSign` and the private key never leaves the manager. The only method
that returns private key material is `ExportPrivateKey`, which returns a copy and
is named so that a search of your code base finds every use. `PublicKeyFor`
returns a copy too. Printing a `keys.KeyPair`, a pointer to one, or a struct,
slice or map holding one in an exported position shows the address and the public
key hash under every `fmt` verb, `%d` and `%x` included, never the private key.
Two shapes `fmt` prints raw and no method can intercept: `%p` applied to a
non-pointer, and a `KeyPair` behind an unexported struct field. Do not hold a
`KeyPair` where a struct dump can reach it that way.

### The keystore file, version 2

A version 2 keystore carries its own KDF identifier and, for Argon2id, the
parameters it was written with (time 3, 64 MiB memory, 4 threads, a 32-byte
derived key). They are in the file so they can be raised later without a format
break; putting them there is only safe with the rules below.

- **A ceiling, against a hostile file.** A header claiming more memory than a
  gigabyte is refused before Argon2id is asked to run with it, so it cannot be
  used as a memory bomb against whatever opens the file.
- **A floor, against a weak one.** Parameters below time 3, 64 MiB and a
  32-byte derived key are refused (`keys.ErrKDFParams`). This is not a defence
  against someone editing your header: the parameters feed the derivation, so
  an edited file simply stops opening, and anyone guessing offline against a
  stolen copy would use the parameters it was really written with. What the
  floor catches is a file that was legitimately written weak, and would
  otherwise open without a word while its protection was worth less than you
  believed.
- **The header is authenticated.** Everything in the file except the
  ciphertext is bound into AES-GCM as additional data: the version, the KDF and
  its parameters, the salt, the nonce, and the unencrypted list of public keys
  and addresses. For that to mean anything the file has to have exactly one
  reading, so a keystore must be one JSON object, carrying only the members
  this release knows, each named once and, with JSON escapes decoded, spelled
  as this release writes it, with nothing after it. Anything else is refused
  rather than ignored, because
  content that does not survive into the values this release decodes is
  content the binding does not cover, and another tool reading the same file
  could see it. The spelling matters because Go's JSON decoder matches a member
  to a field whatever its case: a file naming `PubKeys` would decode here as
  the public key list while a tool comparing bytes saw a member the SDK never
  wrote (`keys.ErrKeystoreHeader`).
- **The address list is checked against the keys.** The unencrypted list is
  what you read to find an address to send to, so it is compared with the
  records that come out of the ciphertext, and a file where the two disagree is
  refused (`keys.ErrPubKeyList`). Version 1 authenticated nothing, so on a
  version 1 keystore this check carries that list on its own.

Version 1 keystores, written by v0.3.6 and earlier, are read as before and
rewritten as version 2 by the next `Save`. The strictness above applies to them
too: a field this release does not recognise, a member named twice, or anything
after the JSON object is refused rather than ignored. Nothing the SDK has ever written
carries either, so this reaches only a file something else annotated; the error
names the field, and removing it restores the file. Nothing is required of you; opening
one yields the same keys and the same addresses. Reading alone does not rewrite,
so a process that only loads leaves the file as it found it. Version 1 is
passphrase-only, so open it with `keys.NewManager`.

The rewrite goes one way. v0.3.6 reads version 1 only, and reports
`unsupported keystore version: 2` for a file this release has saved. Copy the
keystore before you upgrade if you may roll the binary back.

The encryption key is drawn again on every `Save`, from a fresh salt. With an
external key that never changes in your key-management system, that is what
keeps two saves from sharing an AES key.

### State files survive a crash

The keystore, the spent set (`utxo.SpentSet`) and the withdrawal intent file
(`withdraw.FileStore`) are written the same way: to a temporary file in the same
directory, which is synced, renamed into place, and followed by a sync of the
directory. A crash or power loss at any point leaves the previous file or the new
one, never a partial one, and a key, a reserved input or an intent is on disk when
the call that saved it returns without error. An error from `Save`, `MarkBroadcast`,
`Create` or `Update` means the write is not known to be durable. Whether the record stayed
depends on the error: `ErrWrittenNotDurable` is reported after the file is in place
and the record stays, `withdraw.ErrStale` writes nothing, and `withdraw.FileStore`
puts its previous record back on any other failure. The spent set does two things.
`Reserve` puts the set back as it was on every failed write, `ErrWrittenNotDurable`
included: a reservation not known to survive a restart is not held, and the entry the
file may hold is an orphan that the next successful write or `Recover` removes.
`MarkBroadcast` keeps its entries whatever the write said, because the transaction is
out and this process must go on refusing its inputs; the engine reports the write. In
both, `errors.Is` finds `ErrWrittenNotDurable` through `utxo.ErrPersist`. In every case,
alert.

### Passphrase handling

This section is about `keys.NewManager`. On the `NewManagerWithKey` path there
is no passphrase; the at-rest protection is whatever guards the 32-byte key in
your key-management system, and the rules to read instead are that system's.

The passphrase is the whole of the at-rest protection. Argon2id makes guessing
expensive, not impossible.

- Source it from a secrets manager or an operator prompt, not from a file beside
  the keystore.
- An environment variable is readable from `/proc/<pid>/environ` by root and by
  anything that inherits it. It is acceptable for a container whose environment
  you control, and a poor choice on a shared host.
- An unset variable is an empty passphrase, and an empty passphrase is refused
  wherever it would be used (`keys.ErrPassphraseEmpty`): `Load`, `LoadOrCreate`
  and `Save` all report it, so a keystore is never written under it and one
  written under a real passphrase is never opened by a process that lost its
  own. Nothing below that is enforced; the passphrase's strength is yours.
- Never log it, and never include it in a crash report.

### Separate keys by role

Use different keystores, on different hosts, for hot, warm and cold funds. A
single keystore holding everything means one passphrase compromise is total.

Do not reuse a key across mainnet and stagenet. Addresses differ by prefix, so
reuse is not a signing hazard, but it destroys the operational separation that
makes stagenet safe to experiment on.

---

## Memory hygiene

**The SDK zeroes the stack copies it makes, but it cannot zero key material
reliably, and no pure-Go library can.**

`KeyPair.PrivateKey` is a `[]byte`. Go's garbage collector may relocate a slice
during its lifetime, so overwriting the copy you hold does not overwrite copies
it has made. A `Wipe` method would therefore offer assurance it could not keep,
which is why the SDK does not provide one.

What actually reduces exposure, in rough order of effectiveness:

- **Disable core dumps** on the signing process: `ulimit -c 0`, or
  `LimitCORE=0` in a systemd unit.
- **Disable swap**, or encrypt it. Swapped pages persist after reboot.
- **Isolate signing** in its own process with minimal privileges and no inbound
  network exposure, so a compromise elsewhere cannot read its memory.
- **Restrict `ptrace`**: `kernel.yama.ptrace_scope=1` or higher stops one
  unprivileged process attaching to another.
- **Keep the process short-lived** where the workload allows it.

If your threat model includes an attacker who can read process memory, use an HSM
or a hardware-isolated signer. This SDK cannot defend against that.

---

## Signature verification

### A signed transaction

`tx.Transaction.VerifyAll` checks every input the way the node's single-key
Dilithium path does (`src/script/interpreter.cpp`): the witness is two items of
the consensus sizes, the public key carries its `0x00` prefix and hashes to the
output's 32-byte program, the hashtype byte at the end of the signature is
`SIGHASH_ALL`, and the signature verifies over the BIP 143 sighash recomputed from
the transaction with that hashtype. It is stricter than the node in one respect: the
node also accepts an unprefixed 1312-byte key, a form this SDK never emits; nothing
that passes `VerifyAll` is refused by the node. `tx.BuildSignedTransaction` and
`tx.BuildAndSign` call it before they return, so a transaction they hand back has
passed it. Call it yourself after signing by hand and before broadcasting a
transaction that was stored and reloaded:

```go
if err := signed.VerifyAll(); err != nil {
    // Wraps one of tx.ErrUnsigned, tx.ErrWitnessForm, tx.ErrHashType,
    // tx.ErrWrongKey, tx.ErrSignature with the input index. Do not broadcast.
    return err
}
```

The hashtype is read from the witness, not supplied by the caller. The node reads
that byte, refuses the `ANYPREVOUT` types on this path, and computes the sighash
for the other types under BIP 143 rules this SDK does not implement, so any byte
other than `SIGHASH_ALL` is refused (`tx.ErrHashType`). The check costs about
50 µs per input; a 25-input payout verifies in about a millisecond
(`BenchmarkVerifyAllMaxInputs` in `tx/verify_test.go`).

### A signature over your own digest

`keys.Verify` checks an ML-DSA-44 signature against a digest you computed:

```go
ok, err := keys.Verify(pubKey, digest, signature)
if err != nil {
    return fmt.Errorf("malformed key or signature: %w", err)
}
if !ok {
    return errors.New("signature does not verify")
}
```

Note the two-value result. `err` reports malformed input: a public key or
signature of the wrong length, a public key beginning with `0xFF`, the node's
invalid-key marker (`keys.ErrInvalidPublicKey`), or a witness-form signature
(2421 bytes) whose trailing hashtype byte is not `SIGHASH_ALL` (`keys.ErrHashType`). A
cryptographically invalid signature returns `false, nil`. Checking only `err`
accepts every forged signature of the correct size.

`keys.Verify` cannot tell whether your digest is the one the node will compute
from a transaction; that is what `VerifyAll` is for. Use `keys.Verify` for
signatures over messages of your own, such as a signed statement of an address.

### Constant-time behaviour

Constant-time verification is a property of CIRCL's ML-DSA implementation, which
this SDK calls. `keys.Verify` performs its length and hashtype checks and delegates
the comparison, so the guarantee is CIRCL's rather than ours. That is the right
place for it to live, but worth knowing precisely if you are reasoning about side
channels.

If you compare cryptographic values in your own code, use `crypto/subtle`:

```go
if subtle.ConstantTimeCompare(expected, actual) != 1 {
    return ErrMismatch
}
```

### Malleability

ML-DSA signatures are not malleable in the ECDSA sense, so the classic txid
mutation does not apply. The property you should still enforce is agreement:

```go
// Broadcast reports a node txid that differs from the one the SDK computed as
// rpc.ErrTxIDMismatch (the payment is out; hold the inputs, investigate),
// resolves a lost reply against the node, and reports "already in chain" as
// success. rpc.ErrUnknownOutcome means retry these bytes, never rebuild. A
// context that ends during the send is an unknown outcome too.
txid, err := rpcClient.Broadcast(ctx, rawHex, builtTxID)
if err != nil {
    return err
}
```

`tx.BuildAndSign` returns the txid it computed. If the node reports a different
one, the SDK's serialization disagrees with consensus. Stop; do not retry.

---

## Network security

### ElectrumX

An ElectrumX server sees **every address you track**. Over an untrusted path a
plaintext connection discloses your entire deposit set to anyone in between, and
lets them alter the balances and UTXOs you act on. Coin selection acts on that
data, so this is an integrity problem and not only a privacy one.

The client speaks plaintext to a loopback host, because the common deployment is a
server on localhost, and to no other host until you say the path is private. `Connect`
returns `electrumx.ErrPlaintextRemote`, with nothing dialled, for a host that is not
`localhost` or a loopback IP literal while `TLSConfig` is nil and `AllowPlaintext` is not
set. Loopback is read from the host as written and nothing is resolved, so a Docker
service name or a LAN address is a remote host to the client, as it is to the RPC client
below. Enable TLS for anything that is not loopback:

```go
client := electrumx.NewClient("electrum.example.org:50002", 15*time.Second, logger)
client.UseTLS()
if err := client.Connect(ctx); err != nil {
    return err
}
```

`UseTLS` requires TLS 1.2 or better and verifies the server certificate against
the system roots. For a private CA or a pinned certificate, set `TLSConfig`
directly instead of calling `UseTLS`:

```go
client := electrumx.NewClient("electrum.internal:50002", 15*time.Second, logger)
client.TLSConfig = &tls.Config{RootCAs: myPool, MinVersion: tls.VersionTLS13}
if err := client.Connect(ctx); err != nil {
    return err
}
```

`TLSConfig` applies to reconnects as well, and so does the plaintext refusal, since
both go through the one dial. This matters: the client reconnects automatically when
the connection is lost, when two calls in a row time out waiting for a reply, and after
a panic in the refresher goroutine, so a downgrade there would be silent and could last
for days. There is a test that pins it. A call that times out ends the pass it belongs
to, so the second timeout follows on the retry whatever the address count, and a server
that has stopped answering while holding the socket open is replaced after two call
deadlines plus the backoff in force, which is one second after a clean pass and at most
a minute.

Do not set `InsecureSkipVerify`. An unverified TLS connection is worse than a
plaintext one, because it looks secure while an on-path attacker can still
substitute their own certificate.

Where TLS is not available, run ElectrumX on localhost or reach it over a tunnel that
ends on this machine, so the host stays loopback and needs no setting. A private network
segment is what `AllowPlaintext` is for; setting it states that nothing else can read
that segment.

```go
client := electrumx.NewClient("electrumx.internal:50001", 15*time.Second, logger)
client.AllowPlaintext = true // the host is not loopback and the segment is private
```

Every `listunspent` reply is validated as a whole before it reaches the cache
(`electrumx/client.go`, `parseUnspent`): a transaction id that is not 64 hexadecimal
digits, a negative value, a value above the node's per-output ceiling (`types.MaxMoney`,
consensus on one output and not a bound on an address), a negative height, an outpoint
listed twice, a sum that would not fit in an int64, or a result that is not a list is
refused. The cache keeps its previous set and the address records the error, so
`deposit.Monitor` skips and alarms it. The balance across addresses is the indexer's view,
and credit reads your node.

### soqucoind RPC

```go
rpcClient := rpc.NewClient("http://127.0.0.1:33389", rpcUser, rpcPassword, logger)
```

Every request carries the RPC password in a Basic Auth header. The client refuses a
URL whose host is not loopback (the name `localhost`, or an IP literal in `127.0.0.0/8` or
`::1` written as a dotted quad or a bracketed IPv6 address, read from the URL without
resolving it) with `rpc.ErrRemoteNode` before anything is sent, until `AllowRemote` is set.
A URL copied from another deployment, or mistyped, fails instead of handing the password to
whichever host it names. `AllowRemote` permits the host, not plaintext to it: with the flag
set, a non-loopback URL whose scheme is not `https` is refused with `rpc.ErrPlaintextRemote`,
again before anything is sent, so a remote node is reached over `https://` or not at all.
Loopback is read from the URL as written and nothing is resolved, so a Docker service
name, `host.docker.internal`, a Kubernetes service, or another spelling of a loopback
address such as `127.1` or `localhost.` is a remote host to the client even when it reaches
this machine, and takes `AllowRemote` with `https://`, or a tunnel. The client does not follow
an HTTP redirect either: a node never sends one, and a proxy that answers `http://` with a
redirect to `https://` fails as a transport error instead of being followed.

- Bind `soqucoind` RPC to `127.0.0.1` and never expose it publicly. The node itself
  speaks plaintext only.
- Use a long random password. `rpcauth` with a salted hash is preferable to a
  plaintext `rpcpassword` in `soqucoin.conf`.
- For a node on another host, either run a tunnel that ends on this machine, so the
  URL stays loopback and needs no setting, or set `AllowRemote` and use an `https://`
  URL to a TLS terminator in front of the node. Go's default transport verifies the
  certificate against the system roots and refuses an invalid one; the client has no
  option for a private CA or a pinned certificate, so a private CA means a tunnel.
  Once `AllowRemote` is set, `http://` to a remote host is refused by the client
  (`rpc.ErrPlaintextRemote`): the password and every transaction would cross the network
  in plaintext.

```go
node := rpc.NewClient("https://node.internal:33389", rpcUser, rpcPassword, logger)
node.AllowRemote = true // the host is not loopback, and that is intended
```

---

## Input validation

### Addresses

Validate before you build anything. `Validate` takes the expected HRP, so it
checks the network at the same time as the checksum. It accepts exactly what the
node's own `DecodeDestination` accepts as a payment destination: witness version 1
with a 32-byte program. Versions 5 and 7 are USDSOQ script forms, not addresses;
v0.3.3 and earlier accepted them, and paying one is a loss of funds.

```go
if err := address.Validate(types.Mainnet.HRP, userProvidedAddress); err != nil {
    return fmt.Errorf("invalid address: %w", err)
}
```

`withdraw.Engine` applies this check itself, against its `Network`, at `Submit` and again at
`Build`: a destination that is not an address on the engine's network is never recorded by
`Submit` and never signed, whatever your own code did with it first, and a record another process
or an older release wrote into the store with such a destination is failed at `Build`. The prefix
is not part of the script, so nothing after that point would refuse it.

If you accept addresses on more than one network, derive the network from the
address instead of guessing:

```go
network, err := address.NetworkOf(userProvidedAddress)
if err != nil {
    return fmt.Errorf("unrecognized address: %w", err)
}
if network.Name != types.Mainnet.Name {
    return fmt.Errorf("refusing to send to a %s address", network.Name)
}
```

`NetworkOf` refuses a prefix belonging to no supported network, which matters
because a fabricated prefix can carry a perfectly valid bech32m checksum.

The builders enforce this too: they derive each input's script from its own
address and reject a transaction whose inputs mix networks. That check exists
because the script derived from an address is what BIP143 commits to as the
`scriptCode`, so a wrong network is a signing fault and not merely a decoding one.

### Script-output addresses

A witness version 6 address starts with `sq1x` or `ssq1x`. It names a script output. Its 32 bytes are the SHA-256 of a witnessScript.

`Validate`, `Decode` and `ScriptFor` refuse this form. `withdraw.Engine` refuses it at `Submit` and at `Build`. A withdrawal can't pay one.

`address.EncodeWitnessV6` writes the form and `address.DecodeWitnessV6` reads it. `tx.ScriptWitnessV6` builds the output script from the 32 bytes.

An address doesn't show which script it commits to. Derive the witnessScript yourself. Compare its SHA-256 with the decoded bytes.

`tx.ScriptWitnessV6` builds the same script in every chain state. A chain runs a version 6 script from its activation height on. Below that height, consensus does not check the script the address commits to. Fund a version 6 output after the block at the activation height has `nMaxReorgDepth` confirmations. `nMaxReorgDepth` is the node's reorganisation depth limit. The node applies the limit when a header arrives. It doesn't apply it during initial block download. Regtest has no limit and no relay rule for these outputs. `htlc.Fund` waits the swap's depth instead. [Swap contracts](#swap-contracts) has the figures.

The node's relay rule reads the tip once. Through v2.6.1, the mempool keeps what it holds when the tip moves back. The transactions of a disconnected block meet the relay rule again. A transaction the mempool kept can then confirm in a block below the activation height.

### Amounts

**All amounts in this SDK are `int64` shors.** There is no `Amount` type. 1 SOQ is
`types.ShorsPerSOQ` shors. `types.ParseSOQ` converts a decimal SOQ figure to shors
exactly; the RPC client reads every output value the node prints through it, and it accepts
the same form from a user (`"12.5"`, up to eight fraction digits, no sign or
exponent). Nothing validates the amount's meaning on your behalf.

Do not route an amount through `float64`. The builders refuse an amount outside
`0 < v <= tx.MaxMoney` (`tx.ErrInvalidAmount`). The SOQ payment builders refuse a recipient
amount below `tx.MinPaymentValue` (`tx.ErrBelowDust`). The two USDSOQ builders take a smaller
asset amount. A node asks 0.01 SOQ more in fee for each output below 1,000,000. A mint's
authority marker always counts. The USDSOQ builders add 0.01 SOQ to the fee for each such
output. The SOQ payment builders refuse input sums that would overflow.
Treat each refusal as an error of that one request:

```go
// Reject anything non-positive before it reaches a builder.
if amountShors <= 0 {
    return errors.New("amount must be positive")
}
```

A `float64` holds 53 bits of mantissa, about 90,071,992 SOQ in shors. Above that
it rounds silently: `strconv.ParseFloat` on a user-supplied amount can produce a
value that differs from what was typed, and through v0.3.5 the RPC client read the
node's output values that way. `types.ParseSOQ` is exact for every value the node
can print.

### Fee rate is per vByte

`feeRate` in `tx.BuildAndSign` and `tx.BuildSendTransaction` is shors per
vByte, not a flat fee. A single-input ML-DSA payment is 1,073 vB. Use
`types.RecommendedFeeRate` (1,000); below it a default miner does not include the
transaction. The builders cap the fee at `tx.MaxFeeShors` and the rate at
`tx.MaxFeeRateShorsPerVB`, both adjustable, so a typo cannot burn the hot wallet.
Validate before you rely on a broadcast:

```bash
soqucoin-cli testmempoolaccept '["<rawHex>"]'
```

See [Exchange Integration](EXCHANGE_INTEGRATION.md#fee-estimation) for converting
a node fee estimate into a per-vByte rate.

---

## Swap contracts

`htlc` builds the Soqucoin side of a cross-chain swap. The contract is one witness version 6 output. The payee claims it with a 32-byte secret. The payer takes it back from the lock height on.

### Fund through `htlc.Fund`

Below the activation height, anyone who gets a block can spend a version 6 output. `htlc.Fund` asks your node for three activation heights. Their names are `p2wsh_dilithium`, `dilithium_keyhash` and `v6_controlflow`. `Fund` sends nothing until the tip is the swap's depth above each height. It refuses a node that doesn't report all three. Node releases through v2.6.1 don't report them.

The depth is a number of confirmations. It depends on the amount and on two value lines you set in shors: `Terms.Line30` and `Terms.Line120`, or `-line-30-shors` and `-line-120-shors` on `soq-htlc`.

| Amount | Depth |
|--------|:-----:|
| At or below `Line30` | 30 |
| At or below `Line120` | 120 |
| Above both lines, or with no lines set | 288 |

A line of zero is not set. With no lines every swap waits 288 confirmations, about 4.8 hours. That is the one depth the node enforces. A line is the value up to which you accept the risk of a reorganisation. `htlc.MinDepth` gives the depth for an amount and two lines. You can ask for more. `Fund` refuses less, and refuses a negative line or a first line above the second.

`Fund` refuses an amount below `htlc.MinAmount`, 4,352,000 shors: a claim of 1,676 virtual bytes at 2,000 shors a virtual byte (`htlc.MinAmountFeeRate`, twice the recommended rate) and the 0.01 SOQ a claim's one output must hold (`tx.SoftDustLimit`). At the recommended rate a claim's fee is 1,675,000 shors, or 1,676,000 from a lock height of 32,768, and a refund's is 1,667,000. The room above that rate is what a claim needs to replace a refund waiting at the recommended rate, and what a refund needs to be raised.

A claim and a refund pay for the largest form a node relays. Two witness items can change length while the transaction id and the signature stay the same: the key item and the last item. A node relays each at more than one length, and a block producer prices the copy it holds. `htlc.BuildClaim` and `htlc.BuildRefund` price the key item at 1,313 bytes and the last item at 2,421, so the rate you ask holds for every copy.

`htlc.BuildFunding` builds the same transaction in every chain state. It can't see the chain. Make the check of `Fund` yourself before you broadcast what it built.

### Check your own key

The node refuses a public key whose first byte is `0xff`. One ML-DSA-44 key in 256 begins that way. A payer with such a key could never refund. `htlc.KeyHash` refuses that key. Derive your key hash with it before you agree a contract. Each function that signs or audits checks your key before it asks the node and before the signer signs. You can't check the other party's key.

### Find the lock by its script

The other party doesn't have to tell you where its lock is. `htlc.FindLock` and `otherchain.FindLock` read your node's blocks from a start height. They look for outputs that pay the contract's script, and they derive the script from the terms. Start at the tip you recorded with the terms, less the depth.

Anyone who knows the script can pay it. So the lock is the first output in the chain that holds the amount or more. An output with less is passed over, wherever it stands. On Bitcoin, Litecoin and Dogecoin a coinbase output is passed over too, because `Audit` refuses one. `FindLock` returns every other output that pays the script beside the lock. If you claim, claim the lock and none of the others. If you funded, refund each of them.

`FindLock` tells you where an output is. It doesn't tell you that the output is unspent or deep enough. Pass the outpoint to `Audit` before you fund or claim. Store the height and the block hash with it. A reorganisation changes the hash at that height.

`FindLock` refuses a node on another chain and a node that is still syncing. If the chain changes during the read, it answers `ErrTipMoved`. Ask again. On Dogecoin it makes one call for each transaction in the range, and the node needs `-txindex`. Move your start height forward as you record what you have read.

### Audit before you act

`htlc.Audit` compares the funded output with the terms you agreed. It derives the script from the four parameters. An address the other party sent takes no part. `Audit` refuses a spent output and an output with a spend in the mempool. It refuses a value below the amount. It refuses a funding below the depth.

`Audit` also takes the number of blocks the tip must leave before the lock height. Pass the blocks you need to finish your next step. From the lock height on, the payer's refund is valid in the next block. `Audit` refuses when fewer blocks are left. It refuses a number below 1 before it asks the node. `soq-htlc audit` requires the number as `-blocks-to-lock`.

### Pair the two locks

A swap has a lock on each chain. The initiator holds the secret and funds first. The participant funds second, and its lock has to end first. The initiator claims the participant's lock and so shows the secret. The participant then claims the initiator's lock with it. Suppose the initiator's refund becomes valid too soon after the participant's lock height. The initiator can then claim late, refund its own lock, and keep both.

The chains make blocks at different rates, so compare the two lock heights in time. Soqucoin and Dogecoin target one block a minute, Litecoin one every 2.5 minutes, Bitcoin one every 10. `lockpair.Check` refuses a pair unless this holds:

```text
(T_I - tip_I - depth_I - incl_I) * spacing_I / fast_I - elapsed
    >= (max(T_R - tip_R, 0) + incl_R) * spacing_R * slow_R + 1 hour
```

`I` is the initiator's lock and `R` the participant's. `T` is a lock height and `tip` the chain's tip. `elapsed` is the time since the initiator's tip was read. The left side is the least time the participant has. In it the participant sees the secret and broadcasts its claim. The claim gets into a block within `incl_I` blocks and lies `depth_I` deep before the initiator's refund is valid. The right side is the most time the initiator can hold the secret back. That lasts until the participant's lock height and `incl_R` blocks more, when the participant's refund or a claim is in a block. The hour is the participant's own time to notice and act.

| Chain | Target spacing | Fast | Slow | Inclusion floor | Depth floor |
|---|---|---|---|---|---|
| Soqucoin | 60 s | 1.5 | 1.5 | 10 | 30 |
| Bitcoin | 600 s | 1.5 | 1.5 | 3 | 6 |
| Litecoin | 150 s | 1.25 | 1.5 | 6 | 12 |
| Dogecoin | 60 s | 1.25 | 1.5 | 10 | 60 |

A chain can run faster than its target, so the initiator's lock height arrives early. It can also run slower, so the secret appears late. Soqucoin has produced 1.40 times its target blocks over a day. A depth or inclusion of zero selects the floor. `Check` refuses one below the floor.

Where the SDK checks the pair:

- **A swap that starts on Soqucoin.** `otherchain.Participate` takes the initiator's lock as a `lockpair.Lock`. Give it the lock height, the depth of the terms, the tip from `htlc.Audit` and the time of that audit. Pass the depth of the terms, `Terms.Depth`. When that is zero, pass what `htlc.MinDepth` resolves for the amount and the lines: 288 with no lines. A zero in `lockpair.Lock` selects 30. Pass the time `time.Now` returned, unaltered. Add the inclusion you will claim with. It refuses with `lockpair.ErrPair` before anything is signed. `soq-htlc audit` checks the same pair when you name your lock with `-participant-chain`, `-participant-lock-height` and `-participant-tip`.
- **A swap that starts on the other chain.** `htlc.Fund` takes the initiator's lock in `Funding.Initiator`. It refuses a SOQ lock height that ends too late. A funder that holds the secret and funds first sets `Funding.First` instead. `Fund` refuses a funding that sets neither or both with `htlc.ErrRole`. `soq-htlc fund` requires `-first`, or `-initiator-chain`, `-initiator-lock-height` and `-initiator-tip`. Pass the `Tip` of the `otherchain.Lock` that `otherchain.Audit` returned, with the time `time.Now` gave when `Audit` returned.
- **A funding you build yourself.** `htlc.BuildFunding` checks no pair. Call `lockpair.Check` just before you broadcast what it built.

Every second since the initiator's tip was read counts against you. Read the tips just before you fund. Signing and recording take time, so `Fund` checks the pair again after your `Record` function returns. `Participate` reads its node's tip again after the wallet has signed and your record has returned. It checks the pair at that tip. `Initiate` and `Participate` both check there that the tip still leaves `MinDepth` + 1 blocks before the lock height. A funding sent later than that gets its depth at the lock height, and no audit passes it. When a check no longer holds, nothing is sent. `Fund` then hands you the signed funding with `lockpair.ErrPair`. Never send those bytes. `soq-htlc` takes the other chain's tip as a flag and can't check it. Read it from your own node. `soq-htlc fund` counts the time from its own start, so the age of `-initiator-tip` before that is not counted: run the command at once.

An example. An initiator's SOQ lock leaves 400 blocks once your 288 confirmations are in. You plan to lock Litecoin for 200 blocks, about 500 minutes. The left side is (400 − 288 − 30) × 60 / 1.5 = 3,280 seconds. The right side is (200 + 6) × 150 × 1.5 + 3,600 = 49,950 seconds. `Check` refuses the pair. Against that Litecoin lock, the SOQ lock has to leave 1,567 blocks or more.

### Plan the two lock heights

`lockpair.Plan` plans both lock heights from two tips. It gives the smallest pair that passes. Pass each lock with its chain, tip and read time. Add its depth and its inclusion. Pass the moment the pair must still pass. You get the initiator's height first, then the participant's. `Plan` reads no node. It signs nothing. It refuses a pair with a height of 500,000,000 or more. A chain reads such a lock time as a time.

A second rule sets the participant's height. `lockpair.Room` checks it:

```text
T_R - tip_R >= ceil(((depth_I + incl_I) * spacing_I * slow_I + 2 hours + elapsed) * fast_R / spacing_R)
               + 2 * (depth_R + incl_R)
```

Chain R makes blocks before the initiator can claim. The initiator's lock gains its depth in that time. Each party reacts once. The term in `ceil` counts those blocks. `elapsed` is the time since the participant's tip was read. The last term is the participant's lock gaining its depth. The same number of blocks comes again before its height. The initiator's claim needs those.

`Room` protects no coin. `Check` does that. A pair can pass `Check` and fail `Room`. The claims then have too little time. Expect both locks to run out and both parties to refund. The error is `lockpair.ErrShort`. Run `Room` when you read terms. Run it before you fund first. Don't run it when you fund second. The initiator's lock has its depth by then. `Check` is your rule there.

A pair planned for the moment of the read has no slack. The initiator's chain makes one block. `Check` then refuses the pair. Plan for a later moment. `lockpair.Hold` gives the least time ahead. It is one block of each chain. The initiator's chain counts at its fast rate. The participant's counts at its slow rate. That is 940 seconds for a SOQ lock against Bitcoin. Against Litecoin it is 265. A pair planned that far ahead still passes `Check` at later tips. That holds up to the participant's lock height. Both chains have to stay inside the rates of the table. Add the time you give the other party to answer.

An example at the floors. You fund SOQ first at a depth of 288. The other coin is Litecoin. You plan for the moment of the read. The Litecoin lock is 320 blocks ahead, about 13 hours. The SOQ lock is 2,222 blocks ahead, about 37 hours.

The other party checks the pair with its own figures. It may wait a larger depth than you planned with. It may allow a larger inclusion. It then refuses your terms. Plan with the figures the other party uses. On Soqucoin pass the depth `htlc.MinDepth` resolves for the amount.

### The fee rate

`Fund`, `Claim`, `Refund` and `RefundAgain` take the node's estimate when you pass a rate of zero. They ask `estimatesmartfee` for two blocks. They never pay less than 1,000 shors a virtual byte. From node 2.7.0 the estimate covers the rate the next block's standard lane asks of a claim. A lane bid one step above a fixed rate keeps a claim out of a default producer's blocks. The estimate is therefore the default of `soq-htlc` as well.

A claim and a refund keep the limits of package `tx` unless you set `Spend.Bulk`, or `-bulk` on the command. A claim signed ahead of its secret has [limits of its own](#sign-a-claim-before-the-secret-is-public). With it they may pay up to `htlc.BulkFeeRate`, 1,000,000 shors a virtual byte. That is a default producer's bulk rate. A spend at that rate leaves the lane and goes into any block with room. At it the largest claim pays 16.76 SOQ and a refund 16.67 SOQ. An estimate above the ceiling in force is held to the ceiling. The child that raises a claim takes the same ceiling as the raise. Payments and the funding keep the limits of package `tx`.

### Claim with a margin

A claim shows the secret to every node it reaches. `htlc.Claim` makes every check of the audit before it asks the signer. It adds the depth to the blocks you allow for inclusion. It refuses when the lock height is nearer than that sum. Past that point a refund could take the output after the secret is public. `soq-htlc claim` allows 30 blocks for inclusion, `htlc.DefaultInclusion`, when you don't pass `-inclusion`.

A claim pays an address your signer holds a key for. `Claim` refuses any other destination with `htlc.ErrDestination`. Only that key can sign the child that raises the claim's fee.

Signing and recording take time. `Claim` runs the audit again once your `Record` function is done. That second audit reads the tip and the output again. It can find the tip too near the lock height, or the output spent or below the depth. It can also fail to read the node. In each case `Claim` answers `htlc.ErrLockTooNear` with the cause and hands you the signed claim. Nothing was sent. Your next step depends on the secret. Has no chain shown the secret yet? Then don't send those bytes later. They show the secret. The payer's refund is valid from the lock height. Call `Claim` again if you still want the output. It refuses before it signs when the margin is gone.

### Claim with a public secret

Does the other chain already show your secret, or does a mempool hold a claim that shows it? Then you have nothing to keep private. Your claim has to be mined before the payer's refund. Call `htlc.ClaimPublicSecret`, or `soq-htlc claim -secret-public`. It makes every check of `Claim` but the margin, and sends while the output is unspent: inside the margin, at the lock height and past it. A refund that waits in the mempool doesn't stop it. The refund this SDK builds signals replacement. A claim that pays more replaces it at a node. A payer can build a refund that doesn't signal. Every input's sequence is then 0xfffffffe or above. A refund under a lock time may use that sequence. From node 2.7.0 a claim that pays more replaces that refund too. There, a mempool spend of the contract's output that sets a lock time has no opt-out from replacement, and every refund sets one. `ClaimPublicSecret` replaces such a refund as it replaces one that signals. Your claim sets no lock time, so no refund replaces it while it waits. A node before 2.7.0 keeps a refund that doesn't signal and refuses your claim. `ClaimPublicSecret` then returns the node's refusal. `ClaimPublicSecret` reads the waiting refund from your node's mempool and pays what the node asks of a replacement: the fees it replaces, 10 shors a virtual byte, and a higher rate than the refund's. At no rate it pays the larger of that and the estimate. A claim of `htlc.MinAmount` can pay it over a refund at the recommended rate. It refuses with `htlc.ErrNoReplacement`, and sends nothing, when the claim can't pay it within its ceiling and keep 0.01 SOQ. It refuses the same way when the waiting spend neither signals nor sets a lock time. A claim this SDK built is such a spend, and `Raise` raises it. You state the fact it can't check. A secret that no chain shows yet goes public at a tip from which the refund can win. Don't send the bytes in a claim's record instead: they pay the rate they were built at, and a node keeps a waiting refund over them.

### Raise a waiting claim or refund

A claim doesn't signal replacement. Sending it again with a higher fee doesn't replace it. `htlc.Raise`, or `soq-htlc raise`, raises the fee of a claim or a refund your node's mempool holds. It refuses a spend the mempool doesn't hold (`htlc.ErrNotWaiting`) and an output a block already spends (`htlc.ErrSpent`). It never sends the claim itself.

For a claim, `Raise` sends a child. The child spends the claim's output to the same address and signals replacement. It pays the rate for its own size and the claim's largest relayed size, less what the claim pays. A producer that selects by package takes the two together at that rate. When the claim's output can't pay the child and keep 0.01 SOQ, name more outputs of your own key with `Raising.Inputs`, or `-inputs`. The child takes them in order, only as many as it needs. The next raise replaces the child. It pays at least the fees it replaces, 10 shors a virtual byte for its own size, and a higher rate. `Raise` refuses a claim with more than one transaction below it (`htlc.ErrDescendants`): a node compares a replacement with each transaction it replaces, and the mempool reports the claim's descendants only together. It refuses a child fee above 100 SOQ, the most a node's `sendrawtransaction` accepts by default.

For a refund, `Raise` signs a new refund to the same address at a higher rate. It pays at least the fees it replaces and 10 shors a virtual byte. A refund of `htlc.MinAmount` waiting at the recommended rate is raised from 1,010 shors a virtual byte up to 2,010. Above that its output falls below 0.01 SOQ.

At no rate, `Raise` pays the node's estimate. For a claim it pays `htlc.BulkFeeRate` from 10 blocks before the claim would lie less than the depth below the lock height, `htlc.BulkBlocks`, and past the lock height. A default producer takes a spend at that rate outside the standard lane. To hold such a claim out, a sender has to fill the other 700,000 virtual bytes of each block at the bulk rate or above, about 7,000 SOQ a block. At no rate the claim and its child pay at most the contract amount together. A payee whose claim is never mined loses that amount, so the cap never costs more than the loss. A raise that would pay more pays the amount, or refuses with `htlc.ErrRaiseCap` when the node asks more of the child it replaces. A small contract can't reach the bulk rate that way: at it the largest claim alone pays 16.76 SOQ. Give the rate with `Raising.FeeRate` and `Raising.Bulk`, or `-fee-rate` and `-bulk`, to pay more than the contract; a rate you give isn't capped. `soq-htlc raise` takes the amount, the depth and the value lines from the claim's record, since the depth decides when the bulk rate starts, and refuses a terms flag that differs from them. Raise once a block while the claim waits. The node reads its estimate from its own mempool, so a raise at the estimate can find the claim already at it (`htlc.ErrRaised`).

### Refund again each block

From the lock height on, `htlc.Refund` sends your refund once. A node announces a transaction to each peer once. Another node can drop your refund for a claim that pays more, then drop that claim for a spend of its other input. Your node can still hold the refund, or take it back, and doesn't announce it to that node again. No block may then hold it.

Call `htlc.RefundAgain` once a block, from the block after your first refund, with the refund you sent last. `soq-htlc refund -waiting FILE` does the same with the record of the last refund. Each new refund pays more than the last one and more than any refund your node holds, so no node has seen its id. It pays your rate, or the node's estimate at none, and at least what the node asks of a replacement: about 10 shors a virtual byte more each block. Only one refund is ever mined, so you pay one refund's fee. The ceiling of `Refund` holds: 1.667 SOQ at the limits of package `tx`, 16.67 SOQ with `Spend.Bulk`. Above it `RefundAgain` refuses with `tx.ErrFeeTooHigh` and sends nothing. Call it until your refund is in a block at the depth. Once a block spends the output, it sends nothing and answers `htlc.ErrNotFunded`. Your node gives the same answer for an outpoint it doesn't hold. `FindSecret` then names the spend: a claim shows the secret, and a refund is final at the depth.

When a claim waits in your node's mempool, `RefundAgain` sends nothing. It returns the secret with `htlc.ErrClaimWaiting`. `soq-htlc refund -waiting` prints the secret, writes no record and exits with status 3. Claim the other chain with it at once.

Run your node at 2.7.0 or later: from that release a node refuses at relay a claim whose contract input carries a scriptSig, a spend `RefundAgain` can't read (`tx.ErrMalformed`).

Your node sees its own mempool only. To hold your refunds out, a sender has to take each one's place at every block producer, in each block, for a fee above your refund's. Your refund's rate sets that cost, so on a large contract pass a high rate with `Spend.Bulk`.

### Claim on the other chain, and raise it

`otherchain.Redeem` claims a lock on Bitcoin, Litecoin or Dogecoin. The claim shows the secret. From the lock height on, the funder's refund is valid too. Bitcoin Core 32.1 then takes a refund that pays more in place of a waiting claim. The funder holds the secret and can claim your other lock as well. So your claim has to be in a block before the lock height.

`Redeem` keeps a margin. It refuses when the tip leaves fewer blocks than the depth and the inclusion together. The inclusion is the blocks you allow the claim to get in. `Redeem` refuses one below `lockpair.MinInclusion`: 3 on Bitcoin, 6 on Litecoin and 10 on Dogecoin. That is the allowance the pair check counts.

`Redeem`, `RedeemPublicSecret`, `Refund` and `Raise` take an `otherchain.Record` function, as the fundings do. It gets the spend's identifier and its signed bytes before the node does. An error from your function stops the broadcast with `otherchain.ErrRecord`. Recording takes time, so `Redeem` reads the node again once your function is done. That second read can find the tip too near the lock height, a lower tip, or the output gone. `Redeem` then sends nothing and returns no identifier. Your record still holds the claim's bytes, and they show the secret. Don't send them later unless a chain already shows the secret. Call `Redeem` again. On Bitcoin `Refund` asks which spend waits a second time, once your function is done. A claim that reached your node in between stops the refund with `otherchain.ErrClaimWaiting`. Don't send the recorded refund then. It would replace that claim. Read the secret and claim the other lock.

Pass a rate of zero to `Redeem`, `Refund` or `Raise` to pay the node's estimate. The package asks `estimatesmartfee` for 2 blocks, in the conservative mode on Bitcoin and Litecoin. On Dogecoin it pays at least 0.01 DOGE per 1,000 bytes, the rate a block producer takes by fee. It refuses an estimate above 0.01 BTC or LTC per 1,000 bytes, or above 1 DOGE. A claim shows the secret, so it never goes out below what the node asks. It also refuses an estimate the node found for more blocks than `lockpair.MinInclusion`. Each refusal is `otherchain.ErrEstimate`, and nothing is sent. Give a rate then. A regtest node has no estimate.

`otherchain.Raise` raises a claim that waits. Name the claim, or what the last `Raise` returned. Raise once a block while it waits, and before the lock height.

| Chain | A waiting claim at the node | What `Raise` sends |
|---|---|---|
| Bitcoin Core 32.1 | A spend that pays more takes its place, signal or not | The claim signed again at the higher rate |
| Litecoin Core 0.21.5.8 | No spend replaces it | A child that spends the claim's output |
| Dogecoin Core 1.14.9 | Only a spend that signals is replaced, and a claim doesn't signal | A child that spends the claim's output |

On Bitcoin the new claim pays at least the fees it replaces and the node's incremental rate for its size as the node counts it. It replaces every form of the old claim. `Raise` refuses a node whose incremental rate is above 0.01 BTC per 1,000 bytes. At a rate of zero it also refuses, with `otherchain.ErrEstimate`, a replacement the node would take only above that rate. On Litecoin and Dogecoin the child pays the rate for the claim, the earlier children and itself together. A producer of either chain takes them as a package. The next `Raise` spends the last child. The nodes hold 25 transactions in such a chain.

The child is signed with the claim key. On Litecoin and Dogecoin `Redeem` therefore refuses a destination other than that key's key-hash script, with `otherchain.ErrDestination`.

Anyone who relays a claim can re-encode one byte of it, the branch selector. The fee stays the same and the identifier changes. A producer that holds such a copy can't take a child of yours. On Litecoin and Dogecoin your defence is a rate that gets the claim in within its inclusion. Pay that rate the first time.

`otherchain.Refund` on Bitcoin asks the node which spend of the output waits. When it's a claim, `Refund` refuses with `otherchain.ErrClaimWaiting` and sends nothing. The secret is public then. Read it with `otherchain.ExtractSecret` and claim the other lock. A waiting refund of yours is still replaced by the next `Refund`. On Litecoin and Dogecoin the node itself refuses a refund over a waiting claim. On Bitcoin `Refund` needs Bitcoin Core 24.0 or later, for `gettxspendingprevout`.

### Claim on the other chain with a public secret

Does a chain or a mempool already show your secret? Then the margin of `otherchain.Redeem` protects nothing. Your claim has to be in a block before the funder's refund. Call `otherchain.RedeemPublicSecret`. It makes every check of `Redeem` but the margin, and it takes no inclusion. It sends while no block has spent the output: inside the margin, at the lock height and past it.

Claim a secret that is still private with `Redeem`. Inside the margin the funder can refund before your claim is deep, and the claim shows the secret.

From the lock height on, the funder's refund can wait in the mempool.

| Chain | A waiting refund at the node | What `RedeemPublicSecret` does |
|---|---|---|
| Bitcoin Core 32.1 | A claim that pays more takes its place, whatever the refund's sequence | Sends a claim that pays what the node asks |
| Litecoin Core 0.21.5.8 | No spend replaces it | Refuses with `otherchain.ErrNoReplacement` |
| Dogecoin Core 1.14.9 | A refund that doesn't signal keeps its place | Refuses with `otherchain.ErrNoReplacement` |

On Bitcoin the claim pays your rate, or the node's estimate at a rate of zero. It pays at least what the node asks of a replacement. That is the fees of the refund and of every transaction below it, and the node's incremental rate for the claim's size. The claim's rate is also above the rate it replaces. Both use the size the node counts: 20 bytes for each signature operation when the claim has fewer bytes, as one to a bare multisig script has.

The funder sets the refund's fee, so the rise has a bound. `RedeemPublicSecret` pays up to 0.01 BTC per 1,000 bytes without asking. Above that and above your rate it refuses with `otherchain.ErrNoReplacement`, and the error names the rate. Pass that rate to pay it. It refuses the same way when the output can't pay the fee and keep 546 satoshis.

Bitcoin Core refuses a fee above 0.1 BTC per 1,000 bytes from `sendrawtransaction` unless the call raises `maxfeerate`. `RedeemPublicSecret` sends without it. Over a waiting refund it refuses such a claim with `otherchain.ErrNoReplacement` before sending. That error gives the claim's rate and fee, and it does not tell you to pass the rate. No refusal tells you to pass a rate whose claim the node refuses. To pay more, build the claim with `otherchain.BuildClaim` and send it yourself with a `maxfeerate` that admits it. Bitcoin Core takes a `maxfeerate` up to 1 BTC per 1,000 bytes, or 0 for no limit. The funder pays the refund's fee from the lock, so a large lock makes that outbid cheap for the funder.

The funder can answer your claim with a refund that pays more again, and Bitcoin Core 32.1 takes it. Call `RedeemPublicSecret` again while the output is unspent. Each side can outbid the other until a block holds one spend. Your first defence stays a claim in a block before the lock height.

Does a claim of yours wait on Bitcoin? `RedeemPublicSecret` then refuses with `otherchain.ErrClaimWaiting`, and the error names the claim. Raise it with `Raise`.

Litecoin Core and Dogecoin Core have no call that names the spend of an output. `RedeemPublicSecret` can't price a replacement there, and it refuses whatever spend waits. A claim of yours that waits is raised with `Raise`. `otherchain.WaitingSpend` reads a waiting spend there from the mempool's entries.

`RedeemPublicSecret` reads the mempool of your own node, once. A refund that waits only at other nodes isn't counted. On Bitcoin it needs Bitcoin Core 24.0 or later, for `gettxspendingprevout`.

### Sign a claim before the secret is public

You can sign your claim while the secret is unknown, and add the secret later without the key. `htlc.BuildClaimAhead` and `otherchain.BuildClaimAhead` return the signed claim with an empty place for the secret. No signature covers that place. No node accepts the claim while it is empty.

`AddSecret` in the same package completes the claim. Give it the copy, the terms, the output and the secret. It refuses a secret that doesn't hash to the contract's hash. It refuses a copy of another contract, of another output or with a second output, and a signature that doesn't cover the terms. It doesn't judge the destination or the fee. Check both before you store the copy. The destination and the amount it gets are in the copy. The value of the output it spends is not, so the copy alone doesn't show its fee. Take that value from your own audit of the funding, and subtract the amount the copy pays. On Bitcoin, Litecoin and Dogecoin the signature doesn't cover the value. With a `Lock.Value` below the real one, `otherchain.BuildClaimAhead` and `otherchain.AddSecret` pass, and the difference goes to the miner.

Anyone who holds the copy and learns the secret can send the claim. It pays the address you signed for and no other. Nobody can change its fee without the key. Sign at a rate that is still enough on the day you need it. On Soqucoin a copy may pay up to `htlc.MaxAheadFeeRate`, 1,000,000 shors a virtual byte, and up to `htlc.MaxAheadFeeShors`, 100 SOQ. At that rate the largest claim pays 16.76 SOQ. The limits of package `tx` don't apply to it. On the other chains, sign one copy for each fee you may need, and choose before you send. Litecoin and Dogecoin don't replace a claim that waits with another copy.

The claim keeps its transaction id on Soqucoin when the secret is added. On Bitcoin, Litecoin and Dogecoin the id changes. Once the lock height is reached a refund can take the output, so the claim still has to be mined before that.

Package `swap` keeps your copies in the swap's record. Add an entry of kind `swap.EntryClaimAhead` for a claim, or `swap.EntryRefundAhead` for a refund you signed before its lock height, and call `Store.Put`. Write through the `Store` the machine runs on, between two calls of `Step`. Two stores on one directory can write over each other's entries. When `Put` answers `swap.ErrMoved`, a step wrote first: read the record again and add the entry. Write the entry before you hand the copy to anyone. A claim entry names the output it spends in `TxID` and `Index`, and comes after the entry that noted that output. A refund entry names the output in `Spends` and `Index` and holds its own id in `TxID`. It comes after the funding. `Record.Ahead` returns the copies of one kind in the order you wrote them. A record takes `swap.MaxAhead` copies of each kind, which is 24, and each holds a transaction of `swap.MaxAheadBytes` at most, 16,384 bytes. Only a responder's record takes a claim copy.

The copies are in the readable part of the file. A claim from `BuildClaimAhead` holds no secret, and no refund does. The store doesn't check that: never write a finished claim as a copy while its secret is private. The store refuses a copy whose bytes hold the key the record keeps, which is your key on the chain that is not Soqucoin. Anyone who can read the file can send a refund copy from the lock height on, and a claim copy once the secret is public. Both pay the address you signed for. The store doesn't check that the bytes are a claim or a refund of the lock. `AddSecret` checks a claim copy.

The two machines don't read the copies and never send one. `Step` returns the same states and makes the same calls with them or without them. When someone else completes your claim of the output your machine follows, and it is mined, the machine reads it from the chain as your claim, and the swap closes complete at the depth. The machine doesn't raise the fee of a claim its record holds no entry of. Sign the copy at a fee that will still be enough.

A responder's machine follows one output of the other party's lock. Without the secret, that is the output in the record's last `swap.EntryLockSeen` entry. With the secret, it is the output in the `swap.EntryClaimIntent` entry. Before that entry is written, it is the first output of the lock that your node finds. A reorganisation can make the record note another output after you signed a copy. You see an `EntryLockSeen` entry after the copy, with another `TxID` or `Index`. Audit that output and sign a copy of it too. The record doesn't always show the change. Once your own funding is in a block, a step stops looking for another output. It looks again when it holds the secret. While you wait, ask your own node for the output your copy spends. The machine may not see a claim of the earlier output, and the swap may not close by it. Look up the spend of the earlier output on your own node.

A machine holds its own refund back while its claim of the other lock can still confirm, and an initiator's machine shows the secret only while it has signed no refund. Neither rule covers a copy in someone else's hands. Sign a refund copy once your funding has the depth you wait for. Sign it for the identifier the funding has on the chain. On Dogecoin a funding can be mined under another identifier than the one you signed. A copy for the signed one then spends nothing. Whoever holds your refund copy decides when to send it. Hand it only to a holder that keeps it back once the secret is public.

A build of this SDK from before the two kinds refuses a record that holds a copy. The refusal is `swap.ErrRecord` and names the entry: `of a kind this version does not know`. That build runs no step of the swap and takes no new swap in the same directory. Use the build that wrote the record.

`BuildClaimAhead` and `AddSecret` ask no node. Just before you send a completed claim, audit the funding again with `htlc.Audit` or `otherchain.Audit`. Is the secret still private? Then pass the depth you wait for and the blocks you allow for inclusion, added together, as the blocks that must remain before the lock height. Don't send when the audit refuses. The claim shows the secret, and nearer the lock height the funder can refund before your claim is deep. When the secret is already public that margin protects nothing.

### Keep a record of each transaction

`Fund`, `Claim`, `Refund` and `RefundAgain` pass the signed transaction to your `Record` function. The node gets it after that. Store the bytes. After `rpc.ErrUnknownOutcome`, send the same bytes again. Don't call `Fund` a second time. A second call builds a second funding. Its amount stays locked until the lock height. The record of a claim holds the secret.

`otherchain.InitiateByHash` is `Initiate` for a program that keeps the secret sealed and hands over its hash. Store the secret before you call either.

`otherchain.Initiate`, `otherchain.InitiateByHash` and `otherchain.Participate` take an `otherchain.Record` function. It gets the funding's outpoint and its signed bytes before the node does. The wallet chooses the position of the output, so store the outpoint with the bytes. An error from your function stops the broadcast with `otherchain.ErrRecord`. When the broadcast fails, the node may still hold the funding. Audit the stored outpoint. Don't call the function a second time. A funding refused after the record was never sent, and your record still holds its bytes. Before you send stored bytes in either case, make the function's checks again. Ask the node for its chain and its tip. Check that the tip leaves `MinDepth` + 1 blocks before the lock height. If you funded second, run `lockpair.Check` with that tip and the time of the check. The initiator's tip is older by then, and the pair can fail while the lock height is still far enough.

### Read the secret from a block

`htlc.FindSecret` reads mined blocks for the spend of the contract. It accepts a secret by its SHA-256. It doesn't read the mempool. A node that is still syncing may not hold the spend yet. `FindSecret` then answers `rpc.ErrNodeSyncing`. Ask again.

`htlc.WaitingSecret` reads your node's mempool for a claim that waits there. It accepts the secret by its SHA-256 too. Its answer holds for one moment at your node. `soq-htlc secret` reads the mempool when no block spends the output.

A node started with `-witnessprune` discards the witness data of old blocks. It prints a claim there with no witness. `FindSecret` answers `htlc.ErrNoWitness` for such a spend. That answer says nothing about the secret. Ask a node that keeps the data.

### Read the secret on the other chain

`otherchain.FindSpend` reads your node's blocks for the spend of a lock. Give it the lock and the height of the lock's block. It asks the node for the output first. An unspent output has no spend in a block. `FindSpend` then reads no block and answers `otherchain.ErrNoSpend`.

`otherchain.WaitingSpend` reads your node's mempool for the same spend. Its answer holds for one moment at your node. A Bitcoin node names the spend. Litecoin Core and Dogecoin Core have no such call. `WaitingSpend` reads their mempool entries one by one, up to 5,000 in a call. Past that it answers `otherchain.ErrMempoolUnread`. Keep one `otherchain.Seen` for each lock and pass it on every call. Entries it has read are skipped the next time.

Both functions accept a secret by its SHA-256. They read it from the input that spends the lock. A node can't give you a wrong one. Both return a spend with the secret from a node that is still syncing. `FindSpend` gives one from a block that left the chain too. Claim the other lock with it.

A refund shows no secret. Both functions return it with `otherchain.ErrNoSecret`. `FindSpend` first checks that the refund's block is still in the chain. A node that is still syncing answers `otherchain.ErrNodeSyncing` for a refund. The chain it hasn't read may hold a claim.

`otherchain.ErrSpent` means the output is gone and the read found no spend. When `WaitingSpend` answers it, call `FindSpend`. When `FindSpend` answers it, the spend may be below your start height. Or no block holds the lock any more. Find the lock again. Store the height and the block hash of a spend. Compare them with the node on each pass.

### The `soq-htlc` command

`cmd/soq-htlc` runs each step from a terminal. Every rule of the contract is in package `htlc`. The command checks the inputs of a funding itself: it refuses one named twice, spent, unconfirmed, paying another script, or a coinbase output below maturity. The command reads the keystore passphrase from `SOQ_KEYSTORE_PASSPHRASE`. It reads the secret from a file with mode 0600. Neither is a flag. It writes each record to a new file with mode 0600. It refuses a record file that exists.

### Swap errors and the circuit breaker

`resilience.CircuitBreaker` doesn't list the errors of `htlc`. It counts a refusal like `htlc.ErrShallow` as a system failure. That refusal is about one contract. Add the `htlc` errors you expect, and `lockpair.ErrPair`, to `PerRequestErrors` before you pass swap calls through a breaker.

---

## Reporting vulnerabilities

Please do not open a public issue for a security defect.

Email **[security@soqu.org](mailto:security@soqu.org)** with a
description, reproduction steps, and your assessment of the impact. Include a
suggested fix if you have one. The mailbox is monitored and was confirmed
receiving on 2026-09-03; `https://soqu.org/.well-known/security.txt` carries the
same contact. If you have not received an acknowledgement within two business
days, open a private vulnerability report on the GitHub repository so the report
is not lost to a mail problem.

We will acknowledge receipt and give you an initial assessment, and we will agree
a disclosure timeline with you rather than imposing one. We are a small team and
would rather not publish a response-time commitment we cannot consistently meet.

In scope:

- Cryptographic flaws in key generation, signing, or verification
- Key material exposure
- Transaction construction defects, including fee miscalculation and anything
  that produces a signature over the wrong message
- Injection or protocol abuse via the ElectrumX or RPC clients

Reporters are credited in release notes with their permission.

---

## Releases and supply chain

- **Dependencies.** Four direct, three of them linked into the library:
  [Cloudflare CIRCL](https://github.com/cloudflare/circl) for ML-DSA-44, `golang.org/x/crypto` for
  the keystore's Argon2id and the RIPEMD-160 of the other chains' script hashes, and
  `github.com/decred/dcrd/dcrec/secp256k1/v4` (ISC licence) for the other chains' secp256k1
  signatures, imported by `otherchain/` alone, a rule the linter holds. The fourth,
  `go.uber.org/goleak`, is imported only by a test (`electrumx/leak_test.go`). No `replace` directives, no
  vendored code; `go mod verify` is clean. CI runs `govulncheck` on the symbols this module calls and
  `gitleaks` over the full history on every push, and Dependabot proposes updates weekly. GitHub
  Actions are pinned by commit, not by tag.
- **Signed tags.** Release tags are signed with OpenPGP key
  `5C30 55F9 F986 6B23 7D69 A247 32ED 260F 83A0 BA88`. Verify before you depend on a tag:

  ```bash
  gpg --recv-keys 5C3055F9F9866B237D69A24732ED260F83A0BA88
  git tag -v v0.5.0
  ```

- **Reproducibility.** The module is pure Go with no cgo and no code generation, so a build from a
  tag is reproducible with the toolchain declared in `go.mod`. To list exactly what went into a
  binary you built: `go version -m ./your-binary`. To produce a CycloneDX SBOM of the module:

  ```bash
  go run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@latest mod -json -output sbom.json
  ```

---

## Security review status

| Layer | External review |
|-------|-----------------|
| ML-DSA-44 cryptography | [Cloudflare CIRCL](https://github.com/cloudflare/circl), widely deployed and independently analysed |
| Consensus rules, script validation, signing | Soqucoin Core, audited by [Halborn Security](https://halborn.com) across two engagements |
| This SDK's construction and client layer | Verified against the node's own format vectors, against addresses produced by the node's own encoder, and by confirmed on-chain transactions; an internal adversarial review in September 2026 found and fixed defects in every package (see the release notes); no separate external engagement |
| ML-DSA-44 implementation used here | [Cloudflare CIRCL](https://github.com/cloudflare/circl). The node verifies with the pq-crystals reference C implementation, so two independent implementations meet on every signature; their agreement is pinned by signatures verified across the pair and by the confirmed transaction |

Both the cryptography and the consensus rules this SDK targets have been reviewed
externally. The SDK is the integration layer above them, and its agreement with
consensus is established by evidence you can check rather than by assertion:
serialization is pinned byte-for-byte to the node's own format vectors, and
[Verification](VERIFICATION.md) records a confirmed transaction with the
identifiers to decode it and the steps to reproduce it.

As with any integration library, we recommend validating the signing path against
your own known-answer vectors during onboarding, and we would like to hear what
you find. Two of the improvements in recent releases came from exactly that kind
of outside reading.

---

© 2026 Soqucoin Labs Inc., [soqucoin.com](https://soqucoin.com)

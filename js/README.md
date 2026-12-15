# SOQ from Node.js

Deposit addresses and RPC withdrawals for SOQ, in Node.js 20.19 or later, for an exchange that does not run Go. MIT licence, like the rest of this repository.

The keys match the Go SDK (`keys.DeriveSeed`, `keys.FromSeed`). CI checks the vectors in both languages. The withdrawal limits match the SDK's builders. The full guide is [docs/EXCHANGE_INTEGRATION.md](../docs/EXCHANGE_INTEGRATION.md).

## Files

| File | What it does |
|---|---|
| `soq-keys.mjs` | Seed of each deposit index, its address, and the seed key `signrawtransaction` reads |
| `withdraw.mjs` | A withdrawal in three RPC calls, with the SDK's limits and `testmempoolaccept` before the send |
| `test.mjs` | Checks the keys against `vectors.json` and each withdrawal limit against a scripted node. No node needed |
| `regtest-e2e.mjs` | Derives, mines, withdraws and confirms on a regtest node of your own |
| `vectors.json` | Seeds and addresses from the Go SDK, and two keys our node signed with |

One direct dependency, `@noble/post-quantum` 0.6.1 for ML-DSA-44. `package-lock.json` pins it and its three packages by hash.

## Run the tests

```
npm ci --ignore-scripts
npm test
```

The expected line is `ok: 11 vectors, 19 withdrawal cases`.

## Run it end to end

Start a regtest node (v2.5.1 or later):

```
soqucoind -regtest -disablewallet=1 -txindex=1 -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rpcport=<port> -rpcuser=<user> -rpcpassword=<password>
```

Then run `node regtest-e2e.mjs http://127.0.0.1:<port> <user> <password>`. It prints the txid of a confirmed withdrawal.

## Keys

The master is 32 bytes or more of secret random data from your key store. Each index gets its own seed from it. The seed never needs to be stored. It can be derived again from the master and the index.

`addressFromSeed` returns `null` for about one index in 256. That index's public key starts with `0xFF`, which the node reads as invalid. Coins sent there could never be spent. Skip the index and record it as skipped.

| Network | Address prefix | Seed key byte |
|---|---|---|
| mainnet | `sq` | `0x9e` |
| stagenet | `ssq` | `0xfd` |
| regtest | `sq` | `0xef` |

Regtest shares the `sq` prefix with mainnet. Give a regtest host a master of its own.

## Where the key goes

The node signs. The seed key travels inside the `signrawtransaction` request. Run that node on your signing host, with RPC bound to localhost and `disablewallet=1`. `rpcClient` refuses plain http to any other host, and it refuses redirects. The kit never logs a key, and its errors carry none.

## Withdrawal limits

Amounts are BigInt shors (1 SOQ is 100,000,000 shors). Node amounts are converted only when the conversion is exact. `withdraw` sends nothing when any of these fails:

| Check | Limit | Go SDK |
|---|---|---|
| Inputs | 25 or fewer | `utxo.MaxInputsPerTX` |
| Weight | 100,000 or less, counted as four times the vsize | `tx.MaxTxLaneWeight` |
| Fee | 2 SOQ or less, never negative | `tx.MaxFeeShors` |
| Fee rate | 1,000 to 100,000 shors a vbyte | `types.RecommendedFeeRate`, `tx.MaxFeeRateShorsPerVB` |
| Each output | 0.01 SOQ or more, change included | `tx.MinPaymentValue` |
| Node check | `testmempoolaccept` allows it | |

Work the fee out from the vsize of the signed transaction. Peers relay from 100 shors a vbyte, and a default miner includes from 1,000. A fee between the two is relayed and never mined.

A dropped digit in a change output becomes a fee. The fee limit refuses it before any key leaves your process.

Peers refuse an output below 0.01 SOQ unless the fee covers a further charge. Fold change that small into the fee.

`rpcClient` returns each decimal number as the string the node wrote. `toShors` reads it digit by digit, so no amount is rounded.

When `sendrawtransaction` fails, the error carries `txid` and `hex`. The node may have taken the transaction. Look the txid up before you pay from other coins.

From node 2.7.0, a block producer fills a lane of 200,000 weight with transactions below the bulk rate of 10 SOQ a kB. The 100,000 limit keeps a withdrawal well inside that lane. A larger payment needs a consolidation first. See [Transaction Size](../docs/EXCHANGE_INTEGRATION.md#transaction-size).

# soq-swap: a swap from a terminal

`soq-swap` swaps Soqucoin with Bitcoin, Litecoin or Dogecoin. It drives the two machines of package `swap` against your own nodes. Your keys and your records stay on your machine.

The command's tests run against scripted nodes. No test has run it against a real node yet. Treat it as untested on a main network.

Read [Where your coin ends up](#where-your-coin-ends-up) before you swap. This version can't move the coin a swap pays you on the other chain.

## What you need

| You need | Why |
|---|---|
| Your own Soqucoin node | It runs no wallet. The command signs with your keystore. |
| Your own node of the other chain | Run it with its wallet and `-txindex`. The wallet funds the lock there. |
| Both nodes on the loopback address | The client refuses any other address. A tunnel that ends on your machine works. |
| A store directory on a local disk | The command locks it. Use one store for each other chain. |

### One node for each chain

A funding rests on three answers of one node. They are its blocks, its mempool and its tip. Don't put a balancer or a cache in front of a node. Two nodes behind one address break that check. So does a cache that repeats an old tip.

Keep the Bitcoin node on the same machine. A funding reads the whole mempool before it signs. Our estimate for 190,000 entries is one minute on the loopback address. We haven't measured a Bitcoin node. Over a slow link the read can outlast the swap.

## The environment

Passphrases and node passwords are read from the environment. They never go in a flag.

| Variable | Holds |
|---|---|
| `SOQ_SWAP_PASSPHRASE` | The passphrase of the store. |
| `SOQ_KEYSTORE_PASSPHRASE` | The passphrase of your Soqucoin keystore. |
| `SOQ_RPC_URL` | Your Soqucoin node. It defaults to the network's port on `127.0.0.1`. |
| `SOQ_RPC_USER` and `SOQ_RPC_PASSWORD` | The login of that node. |
| `SOQ_OTHER_RPC_URL` | Your node of the other chain. Put the wallet's path in the URL. |
| `SOQ_OTHER_RPC_USER` and `SOQ_OTHER_RPC_PASSWORD` | The login of that node. |

A lost store passphrase loses the other chain's key of every open swap. The refunds and claims there go with it.

## The three commands

Every command takes `-store`, `-keystore` and `-address`. `-address` is the payment address of your Soqucoin key. Change, claims and refunds on Soqucoin pay it. It must be an address of the swap's network. Use one address for a store.

```
soq-swap request -store D -keystore F -address A -offer offer.json -board HOST -out request.json -terms terms.json
soq-swap take    -store D -keystore F -address A -inputs TXID:N -offer offer.json -request request.json -out terms.json
soq-swap run     -store D -keystore F -address A -inputs TXID:N
```

| Command | Who runs it | What it does |
|---|---|---|
| `request` | The taker | Writes the request. Waits for the maker's terms. Stores the swap. Prints its identifier. |
| `take` | The maker | Reads the request. Stores the swap with its secret. Writes the terms. Prints the identifier. |
| `run` | Both | Passes over every swap in the store. Repeats until each swap is finished. |

The two of you pass three files: the offer, the request and the terms. None holds a secret.

The files aren't signed. Read the offer's amounts before you answer it. Pass the files over a channel you trust. Both commands print the swap's identifier. Compare the two before either of you starts `run`.

`request` keeps running until the terms arrive or the wait ends. The wait is the offer's `answer_seconds`. It draws your key of the other chain and keeps it in memory. The key reaches the disk inside the sealed record. Did the command stop while it waited? Then it stored nothing. Run it again. The new request names a new key. Send the new file.

`request` reads both of your nodes before it writes the request. A terms file left by an earlier request is passed over. A node that stops answering doesn't end the request. The command tries again until the wait ends. It accepts no terms after that.

`take` gives the swap up if it can't write the terms. Run it again.

Stop `run` with Ctrl-C. A stop at any moment is safe. The record is on disk before each transaction is sent.

## The store and its lock

One process uses a store at a time. Each command takes the operating system's lock on the directory. A second command on the same directory is refused. It asks no node and signs nothing. Its message says another `soq-swap` holds the directory.

The lock is why `take` and `request` can't run beside `run`. Stop `run` before you open a new swap. Start it again afterwards.

`request` holds the store for its whole wait. Nothing watches the store's other swaps for that time. Don't open a second swap in a store while one is live. Use another store for it.

Two processes on one store could each fund the same lock. One secret would then open both outputs. The lock prevents that on one machine. It can't see a second machine. Keep the store on a local disk and off network shares.

The command takes no lock on Windows. It refuses to run there.

## The figures

The command sets no depth, no inclusion and no fee rate of its own. They come from the SDK. No flag changes them.

| Chain | Confirmations it waits for | Blocks it allows a spend |
|---|---|---|
| Soqucoin | 288 | 30 |
| Bitcoin | 6 | 3 |
| Litecoin | 12 | 6 |
| Dogecoin | 60 | 10 |

Soqucoin's 288 holds for every amount today. The SDK has value lines for smaller amounts. This command sets none.

Fees are the node's estimate. A test network's node often gives no estimate. There, `-test-fee-per-kb` names the rate of a claim and a refund on the other chain. The flag is refused on a main network. A raise pays the node's estimate on every network. On regtest no raise is signed.

## Inputs on Soqucoin

Your Soqucoin node has no wallet. Name the outputs to fund from with `-inputs`. Write each as `txid:vout` and separate them by commas. They must be confirmed outputs of `-address`. The command reads each from the node when it funds. It refuses an output that is spent, unconfirmed or paying another address. It refuses an immature coinbase output too.

One funding spends every output you name. The change goes back to `-address`. Name new outputs before the next funding.

Do you claim on Soqucoin and fund on the other chain? Then name no inputs.

## Where your coin ends up

On Soqucoin a claim and a refund pay `-address`.

On the other chain they pay the swap's own key. That key is sealed in the swap's record. This version has no command that moves that coin on. It has none that shows the key. Keep the store and its passphrase until a version does.

## Keys and signing

| Key | Where it lives | What signs with it |
|---|---|---|
| Your Soqucoin key (ML-DSA-44) | Your keystore file. | This command. |
| The other chain's key of a swap | The swap's sealed record. | This command. |
| The other chain's funding keys | Your node's wallet. | Your node. |

The command signs in its own process. A call to a node has a time limit. Signing and writing the record have none.

## Time

| What | How long |
|---|---|
| One call to a node | 1 minute at most |
| One pass over one swap | 10 minutes at most |
| The pause between two passes | 30 seconds |

A node that doesn't answer costs one pass of one swap. The next pass reads everything again.

## What `run` prints

`run` prints a line when a swap's state changes. The line holds the time, the swap's identifier and the state. An error follows the state in brackets. The same line isn't printed twice in a row.

| State | Meaning | What you do |
|---|---|---|
| `watching` | You're the taker. Your coin isn't sent yet. The maker's lock isn't deep enough. | Wait. |
| `funding` | Your funding is in no block yet. | Wait. |
| `locked` | Your lock is funded. The other side's step is next. | Wait. |
| `claiming` | A claim is intended or signed. No node holds it. | Read the error beside it. |
| `claimed` | Your claim waits or isn't deep enough yet. | Wait. |
| `refunding` | The command is taking your own lock back. | Wait. |
| `closed-complete` | Your claim of the other side's coin is deep enough. | Nothing. |
| `closed-refunded` | Both locks went back. | Nothing. |
| `closed-clean` | The swap ended before anything was signed. | Nothing. |
| `closed-lost` | Your claim lost to a spend of the other side. | Read the section below. |
| `attention` | The command won't choose for you. | Read the section below. |

### Lines that read oddly

| The line says | What happened | What you do |
|---|---|---|
| The mempool is read | The node's mempool is large. The command reads it over several passes. The step that needs it waits. | Wait. The passes follow with no pause. A restart reads from the start. |
| A transaction that pays this lock waits | A funding is already out. It's in the mempool or the wallet. The line names it. | Wait for it to confirm. An abandoned wallet entry blocks this swap's funding for good. |
| A block arrived between two answers | A block came during the check. Nothing was signed. | Wait. Does it repeat on every pass? Then blocks arrive faster than your node answers. The swap won't start. |
| The lock height is too near | Too few blocks are left to claim safely. The record may hold a signed claim that was never sent. | Wait. A signed claim holds your own refund back. The refund goes once the other lock is spent. |
| The node prunes witnesses | Your Soqucoin node can't show how a lock was spent. | Point `SOQ_RPC_URL` at a node that keeps witnesses. |
| The node gives no fee estimate | A raise pays the estimate. Without one no raise is signed. | On regtest, nothing. Elsewhere, check the node. |
| A node is of another chain or network | It's the wrong node. | Check the two URLs. A store works with one node for each chain. |
| The settings run no such step | Often a funding on Soqucoin with no `-inputs`. | Start `run` again with `-inputs`. |
| A node did not answer | A call or the pass ran out of time. | Check the node. |
| An error is not printed | Its text carried the swap's secret or key. The command withheld it. | Read the node's own log. |

The words "nothing was sent" mean what they say. Without them a node may hold the transaction.

A node can refuse bytes it once took. That happens when every output of the transaction is spent and the node has no index. Run the other chain's node with `-txindex`.

### `attention` and `closed-lost`

`attention` means the record and the chain don't fit one rule of the machine. A secret that is still private stays private in this state. The cases:

| Case | What you do |
|---|---|
| Your own lock is gone | Your node shows no output of it. The secret is known or a claim is signed. The command funds nothing again. Check that your node is in sync. |
| The record holds no funding of your lock | The chain holds one. The record is older. Don't fund again. |
| Your refund is held back | Your claim of the other lock is signed. It can still confirm. The refund waits for it. |
| Two outputs pay your lock | The command shows no secret. It takes each output back from the lock height. |

`closed-lost` means a spend of the other side won. Your own lock can still hold your coin. `run` keeps reading such a swap and takes that coin back. It doesn't end by itself while the store holds one. Stop it once your node shows your lock spent.

This version has no step by hand. It can't send a refund of your choice or adopt an output. Keep the store and its passphrase. A later version adds those steps.

## What isn't built

| Not built | Until then |
|---|---|
| Making an offer | The maker's program or a board's client writes the offer file. |
| Moving coin off a swap's key | Keep the store and its passphrase. |
| A refund by hand | Keep the store and its passphrase. |
| Giving a swap up | Let it run to its refund. |
| A mark for a restored record | Never put an older record back. |
| A watcher that alerts you | Read what `run` prints. |
| The maker's limits | Take one request at a time. |

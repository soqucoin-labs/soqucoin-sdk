// End to end against a regtest node of your own: derive a deposit address, mine to it, withdraw over RPC.
// Start the node with: -regtest -disablewallet=1 -txindex=1 -rpcbind=127.0.0.1 -rpcuser=... -rpcpassword=...
// Run: node regtest-e2e.mjs http://127.0.0.1:<rpcport> <user> <password>
import { randomBytes } from 'node:crypto';
import { seedForIndex, addressFromSeed } from './soq-keys.mjs';
import { rpcClient, withdraw, toShors } from './withdraw.mjs';

const [url, user, password] = process.argv.slice(2);
const rpc = rpcClient(url, user, password);
const master = randomBytes(32);

const pick = (from) => {
  for (let i = from; ; i++) {
    const seed = seedForIndex(master, 'regtest', i);
    const address = addressFromSeed(seed, 'regtest');
    if (address) return { i, seed, address };
  }
};
const payer = pick(0);
const payee = pick(payer.i + 1);

// Regtest coinbase matures after 60 blocks.
const hashes = await rpc('generatetoaddress', [61, payer.address]);
const block = await rpc('getblock', [hashes[0], 2]);
const cb = block.tx[0];
const value = toShors(cb.vout[0].value);
const amount = 1000n * 100_000_000n;
const fee = 10_000_000n;

const txid = await withdraw(rpc, 'regtest', [{ txid: cb.txid, vout: 0, seed: payer.seed }], {
  [payee.address]: amount,
  [payer.address]: value - amount - fee,
});
await rpc('generatetoaddress', [1, payer.address]);
const tx = await rpc('getrawtransaction', [txid, true]);
const paid = await rpc('gettxout', [txid, 0, false]);
if (tx.confirmations !== 1 || toShors(paid.value) !== amount) throw new Error('withdrawal not confirmed as sent');
console.log(`ok: ${txid} confirmed, ${paid.value} SOQ to ${payee.address}, vsize ${tx.vsize}`);

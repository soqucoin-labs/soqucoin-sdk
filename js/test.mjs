// Checks soq-keys.mjs against vectors.json and withdraw.mjs against a scripted node. No node needed.
// Run: npm ci && npm test
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { seedForIndex, addressFromSeed, seedKey } from './soq-keys.mjs';
import { withdraw, rpcClient, toShors, formatSOQ, MAX_INPUTS } from './withdraw.mjs';

const V = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url)));
const unhex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const NET = { sq: 'mainnet', ssq: 'stagenet' };
let vectors = 0;
let cases = 0;

// The Go SDK's per-index seeds and their addresses, one key the node refuses among them.
const master = unhex(V.sdk_derivation.master);
for (const v of V.sdk_derivation.vectors) {
  const seed = seedForIndex(master, NET[v.hrp], v.index);
  assert.equal(Buffer.from(seed).toString('hex'), v.seed, `seed ${v.hrp}/${v.index}`);
  assert.equal(addressFromSeed(seed, NET[v.hrp]), v.invalid_key ? null : v.address, `address ${v.hrp}/${v.index}`);
  vectors++;
}
assert.ok(V.sdk_derivation.vectors.some((v) => v.invalid_key), 'a refused key is covered');

// The keys the node signed with, and the addresses it spent from.
for (const v of V.node_signing.vectors) {
  const seed = unhex(v.seed);
  assert.equal(addressFromSeed(seed, 'regtest'), v.address, `node address ${v.seed_rule}`);
  assert.equal(seedKey(seed, 'regtest'), v.seed_key_regtest, `node seed key ${v.seed_rule}`);
  vectors++;
}

assert.throws(() => seedForIndex(new Uint8Array(31), 'mainnet', 0), /32 bytes/);
assert.throws(() => addressFromSeed(new Uint8Array(32), 'testnet'), /unknown network/);
assert.throws(() => seedForIndex('ab'.repeat(32), 'mainnet', 0), /not a string/);
assert.throws(() => seedKey('x'.repeat(32), 'mainnet'), /32 bytes/);
assert.throws(() => addressFromSeed('x'.repeat(32), 'mainnet'), /32 bytes/);

// ---- withdraw against a scripted node ----

const PAYEE = 'sq1payee';
const CHANGE = 'sq1change';
const SEED = new Uint8Array(32).fill(7);
const coin = (i) => ({ txid: i.toString(16).padStart(64, '0'), vout: 0, seed: SEED });

// A node that holds every outpoint at `value` SOQ and reports `vsize` for the signed transaction.
function node({ value = 100, vsize = 1073, complete = true, allowed = true, sendFails = false, sendReturns = 'txid' } = {}) {
  const calls = [];
  const rpc = async (method, params) => {
    calls.push({ method, params });
    switch (method) {
      case 'gettxout':
        return { value, scriptPubKey: { hex: '5120' + '00'.repeat(32) } };
      case 'createrawtransaction':
        return 'raw';
      case 'signrawtransaction':
        return { hex: 'signed', complete, errors: complete ? undefined : [{ error: 'x' }] };
      case 'decoderawtransaction':
        return { txid: 'txid', vsize };
      case 'testmempoolaccept':
        return [{ allowed, 'reject-reason': allowed ? undefined : 'min relay fee not met' }];
      case 'sendrawtransaction':
        if (sendFails) throw new Error('fetch failed');
        return sendReturns === 'nothing' ? undefined : sendReturns;
    }
    throw new Error(`unexpected ${method}`);
  };
  return { rpc, calls, sent: () => calls.some((c) => c.method === 'sendrawtransaction') };
}

async function refuses(n, inputs, outputs, pattern) {
  await assert.rejects(withdraw(n.rpc, 'mainnet', inputs, outputs), pattern);
  assert.equal(n.sent(), false, `nothing sent for ${pattern}`);
  cases++;
}

// A change output with a digit dropped leaves 90 SOQ as fee.
{
  const n = node();
  await refuses(n, [coin(1)], { [PAYEE]: 9n * 10n ** 8n, [CHANGE]: 10n ** 8n }, /fee 90\.00000000 SOQ is above 2\.00000000/);
  assert.equal(n.calls.some((c) => c.method === 'signrawtransaction'), false, 'no key leaves before the fee check');
}
await refuses(node(), Array.from({ length: MAX_INPUTS + 1 }, (_, i) => coin(i)), { [PAYEE]: 1n }, /over 25 inputs/);
await refuses(node({ vsize: 25_001 }), [coin(1)], { [PAYEE]: 99n * 10n ** 8n }, /weight 100004 is above 100000/);
await refuses(node({ vsize: null }), [coin(1)], { [PAYEE]: 99n * 10n ** 8n }, /no vsize/);
await refuses(node({ allowed: false }), [coin(1)], { [PAYEE]: 99n * 10n ** 8n }, /refused: min relay fee not met/);
await refuses(node({ complete: false }), [coin(1)], { [PAYEE]: 99n * 10n ** 8n }, /signing incomplete/);
await refuses(node({ value: 90071992.54740993 }), [coin(1)], { [PAYEE]: 10n ** 8n }, /not an exact shor count/);
await refuses(node(), [coin(1)], { [PAYEE]: 99.5 }, /positive BigInt shors/);
await refuses(node(), [coin(1)], { [PAYEE]: 0n }, /positive BigInt shors/);
await refuses(node(), [coin(1), coin(1)], { [PAYEE]: 1n }, /listed twice/);
await refuses(node(), [coin(1)], { [PAYEE]: 101n * 10n ** 8n }, /outputs exceed inputs by 1\.00000000/);
await refuses(node(), [], { [PAYEE]: 1n }, /no inputs/);
await refuses(node(), [coin(1)], {}, /no outputs/);
// Change of 0.00999999 SOQ: peers ask a dust fee the withdrawal does not carry.
await refuses(node(), [coin(1)], { [PAYEE]: 99n * 10n ** 8n, [CHANGE]: 999_999n }, /below 0\.01000000 SOQ/);
// 1 SOQ of fee on a 500-vbyte transaction is 200,000 shors a vbyte.
await refuses(node({ vsize: 500 }), [coin(1)], { [PAYEE]: 99n * 10n ** 8n }, /fee rate above 100000/);
// One shor under 1,000 a vbyte on the signed size: relayed, but a default miner leaves it out.
await refuses(node({ value: 0.1, vsize: 3000 }), [coin(1), coin(2), coin(3)], { [PAYEE]: 20_000_000n, [CHANGE]: 7_000_001n }, /fee below 3000000 shors: 1000 shors a vbyte of 3000/);

// A good withdrawal: three coins under one seed, exact amounts as strings, one key, the send last.
// The fee is 3,000,000 shors on 3,000 vbytes, exactly 1,000 a vbyte.
{
  const n = node({ value: 0.1, vsize: 3000 });
  const txid = await withdraw(n.rpc, 'mainnet', [coin(1), coin(2), coin(3)], {
    [PAYEE]: 20_000_000n,
    [CHANGE]: 7_000_000n,
  });
  assert.equal(txid, 'txid');
  const order = n.calls.map((c) => c.method).filter((m) => m !== 'gettxout');
  assert.deepEqual(order, ['createrawtransaction', 'signrawtransaction', 'decoderawtransaction', 'testmempoolaccept', 'sendrawtransaction']);
  assert.deepEqual(n.calls.find((c) => c.method === 'createrawtransaction').params[1], {
    [PAYEE]: '0.20000000',
    [CHANGE]: '0.07000000',
  });
  const sign = n.calls.find((c) => c.method === 'signrawtransaction').params;
  assert.equal(sign[2].length, 1);
  assert.equal(sign[1][0].amount, '0.10000000');
  cases++;
}

// A send whose answer is lost: the error carries the txid and the signed bytes to reconcile with.
await assert.rejects(withdraw(node({ sendFails: true }).rpc, 'mainnet', [coin(1)], { [PAYEE]: 99n * 10n ** 8n }), (err) =>
  err.txid === 'txid' && err.hex === 'signed');
cases++;
// A send that answers with no txid, or another one, is not taken as sent.
for (const sendReturns of ['nothing', null, '', 'other']) {
  await assert.rejects(withdraw(node({ sendReturns }).rpc, 'mainnet', [coin(1)], { [PAYEE]: 99n * 10n ** 8n }), (err) =>
    /sendrawtransaction returned/.test(err.message) && err.txid === 'txid' && err.hex === 'signed');
}
cases++;

// rpcClient: no plain http off this host, no redirect, amounts kept as the node wrote them.
assert.throws(() => rpcClient('http://10.0.0.5:22555', 'u', 'p'), /on this host, or https/);
assert.throws(() => rpcClient('http://node.example:22555', 'u', 'p'), /on this host, or https/);
{
  const realFetch = globalThis.fetch;
  let init;
  globalThis.fetch = async (_url, i) => {
    init = i;
    return new Response('{"result":{"value":67108864.00000002,"note":"1.5","n":3},"error":null}');
  };
  try {
    for (const url of ['http://127.0.0.1:1', 'http://localhost:1', 'http://[::1]:1', 'https://node.example']) {
      const out = await rpcClient(url, 'u', 'p')('gettxout', []);
      assert.equal(init.redirect, 'error');
      assert.deepEqual(out, { value: '67108864.00000002', note: '1.5', n: 3 });
      assert.equal(toShors(out.value), 6_710_886_400_000_002n);
    }
  globalThis.fetch = async () => new Response('{"message":"upstream unavailable"}', { status: 502 });
  await assert.rejects(rpcClient('http://127.0.0.1:1', 'u', 'p')('sendrawtransaction', []), /HTTP 502, not a JSON-RPC reply/);
  globalThis.fetch = async () => new Response('null');
  await assert.rejects(rpcClient('http://127.0.0.1:1', 'u', 'p')('sendrawtransaction', []), /not a JSON-RPC reply/);
  } finally {
    globalThis.fetch = realFetch;
  }
}

assert.equal(toShors(0.1), 10_000_000n);
assert.equal(toShors(100000), 10_000_000_000_000n);
assert.equal(formatSOQ(1n), '0.00000001');
assert.equal(formatSOQ(250_000_000_000_000n), '2500000.00000000');
assert.throws(() => toShors(0.123456789), /exact shor count/);
assert.equal(toShors('0.1'), 10_000_000n);
assert.equal(toShors('20000000000.00000000'), 2_000_000_000_000_000_000n);
assert.throws(() => toShors('0.123456789'), /exact shor count/);
assert.throws(() => toShors('-1.0'), /exact shor count/);
assert.throws(() => toShors('1e8'), /exact shor count/);

console.log(`ok: ${vectors} vectors, ${cases} withdrawal cases`);

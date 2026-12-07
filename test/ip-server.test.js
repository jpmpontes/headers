'use strict';
process.env.ALLOW_PRIVATE = '1';
const test = require('node:test');
const assert = require('node:assert');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { handleIp } = require('../swa/api/src/lib/handler');

const freePort = () => new Promise((res) => { const s = net.createServer().listen(0, () => { const p = s.address().port; s.close(() => res(p)); }); });
let child, base;
test.before(async () => {
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], { env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', STATUS_FETCH: '0', TURNSTILE_SITE_KEY: '', TURNSTILE_SECRET_KEY: '' } });
  await new Promise((res, rej) => { child.stdout.on('data', (d) => { if (String(d).includes('"ev":"start"')) res(); }); child.on('error', rej); setTimeout(() => rej(new Error('servidor não iniciou')), 5000); });
});
test.after(() => child.kill());

test('/api/ip sem q: devolve o IP do visitante (aqui, local/privado) sem consultar terceiros', async () => {
  const r = await fetch(`${base}/api/ip`);
  assert.strictEqual(r.status, 200);
  assert.match(r.headers.get('cache-control'), /no-store/);
  const d = await r.json();
  assert.strictEqual(d.ip, '127.0.0.1');
  assert.strictEqual(d.publico, false);
});

test('/api/ip?q=: privado volta marcado, entrada inválida é 400', async () => {
  const ok = await (await fetch(`${base}/api/ip?q=10.0.0.5`)).json();
  assert.strictEqual(ok.resultados[0].publico, false);
  assert.match(ok.resultados[0].motivo, /privado|reservado/);
  for (const q of ['999.1.1.1', '%3Cscript%3E', 'a%20b.com']) {
    const r = await fetch(`${base}/api/ip?q=${q}`);
    assert.strictEqual(r.status, 400, q);
    assert.ok((await r.json()).error);
  }
});

test('página /ip e /ip.js são servidas', async () => {
  const p = await fetch(`${base}/ip`);
  assert.strictEqual(p.status, 200);
  assert.match(await p.text(), /Consulta <span>de IP<\/span>/);
  const j = await fetch(`${base}/ip.js`);
  assert.strictEqual(j.status, 200);
  assert.match(j.headers.get('content-type'), /javascript/);
});

test('handleIp (Azure): limite de 30/min por IP e log sem o IP em claro nem o IP consultado', async () => {
  const logs = [];
  const ip = '9.9.9.77';
  let last;
  for (let i = 0; i < 31; i++) last = await handleIp({ q: '10.1.2.3', ip, log: (o) => logs.push(o) });
  assert.strictEqual(last.status, 429);
  assert.ok(logs.length === 30);
  const txt = JSON.stringify(logs);
  assert.ok(!txt.includes(ip) && !txt.includes('10.1.2.3'));
  assert.strictEqual(logs[0].kind, 'consulta');
  const mine = await handleIp({ ip: '9.9.9.78' });
  assert.deepStrictEqual(mine.body, { ip: '9.9.9.78', versao: 4, publico: true });
});

'use strict';
const test = require('node:test');
const assert = require('node:assert');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { fakeResolver } = require('./helpers');
const { lookalikeApi, generate } = require('../src/lookalike');
const { handleLookalike } = require('../swa/api/src/lib/handler');

const doms = (d) => generate(d).map((x) => x.dominio);
const tipo = (d, dom) => generate(d).find((x) => x.dominio === dom)?.tipo;

test('generate: cobre os tipos de variação, sem repetidos, sem o original e dentro do limite', () => {
  const g = generate('bradesco.com.br');
  const set = new Set(g.map((x) => x.dominio));
  assert.strictEqual(set.size, g.length);
  assert.ok(!set.has('bradesco.com.br'));
  assert.ok(g.length > 60 && g.length <= 160, String(g.length));
  assert.strictEqual(tipo('bradesco.com.br', 'bradesco.com'), 'outra terminação');
  assert.strictEqual(tipo('bradesco.com.br', 'bradesc0.com.br'), 'caractere parecido');
  assert.strictEqual(tipo('bradesco.com.br', 'bradeso.com.br'), 'letra a menos');
  assert.strictEqual(tipo('bradesco.com.br', 'brdaesco.com.br'), 'letras trocadas de lugar');
  assert.strictEqual(tipo('bradesco.com.br', 'braddesco.com.br'), 'letra repetida');
  assert.strictEqual(tipo('bradesco.com.br', 'brad-esco.com.br'), 'hífen no meio');
  assert.strictEqual(tipo('bradesco.com.br', 'bradesco-seguro.com.br'), 'palavra acrescentada');
  assert.strictEqual(tipo('bradesco.com.br', 'bradesvo.com.br'), 'tecla vizinha');
  assert.ok(g.some((x) => x.tipo === 'letra de outro alfabeto' && x.dominio.includes('xn--')));
  assert.ok(g.every((x) => /^[a-z0-9.-]+$/.test(x.dominio)));
});

test('generate: usa o domínio registrável (subdomínio é ignorado) e "rn"/"vv"', () => {
  assert.deepStrictEqual(doms('www.mail.exemplo.com.br'), doms('exemplo.com.br'));
  assert.ok(doms('modern.com').includes('modem.com'));
  assert.ok(doms('vvest.com').includes('west.com'));
});

const base = { 'MX bradesc0.com.br': [{ exchange: 'mx.x.example', priority: 10 }], 'A bradesc0.com.br': ['9.9.9.9'], 'MX bradesco.com': 'NXDOMAIN' };
const T = { ...base, 'A bradeso.com.br': ['1.1.1.1'], 'MX bradeso.com.br': [{ exchange: '', priority: 0 }], 'A brad-esco.com.br': ['1.1.1.1'] };

test('lookalikeApi: classifica livre, registrado sem e-mail e registrado com e-mail; ordena e-mail primeiro', async () => {
  const resolver = fakeResolver(T, { nxdomain: true });
  // MX de brad-esco existe sem dados: o fake devolve ENOTFOUND, então só lista o que tem MX/NODATA explícito
  const r = await lookalikeApi({ d: 'bradesco.com.br', resolver });
  assert.strictEqual(r.status, 200);
  const b = r.body;
  assert.strictEqual(b.dominio, 'bradesco.com.br');
  assert.strictEqual(b.verificadas, b.geradas);
  assert.strictEqual(b.incompleto, false);
  assert.strictEqual(b.registrados[0].dominio, 'bradesc0.com.br');
  assert.strictEqual(b.registrados[0].email, true);
  assert.strictEqual(b.registrados[0].site, true);
  const so = b.registrados.find((x) => x.dominio === 'bradeso.com.br');
  assert.strictEqual(so.email, false); // MX nulo = não recebe e-mail
  assert.ok(!b.registrados.some((x) => x.dominio === 'bradesco.com'));
  assert.match(b.aviso, /não significa golpe/);
});

test('lookalikeApi: falha de DNS vira "indeterminada" e não entra na lista nem no cache', async () => {
  const falha = fakeResolver({}, { nxdomain: true });
  const orig = falha.resolveMx;
  let n = 0;
  falha.resolveMx = async (x) => { if (n++ < 5) { const e = new Error('x'); e.code = 'ESERVFAIL'; throw e; } return orig(x); };
  const r = await lookalikeApi({ d: 'semcache.com.br', resolver: falha });
  assert.strictEqual(r.body.indeterminadas, 5);
  assert.strictEqual(r.body.totalRegistrados, 0);
  const again = await lookalikeApi({ d: 'semcache.com.br', resolver: fakeResolver({}, { nxdomain: true }) });
  assert.strictEqual(again.body.indeterminadas, 0); // não reaproveitou a resposta incompleta
});

test('lookalikeApi: cache de 10 min por domínio', async () => {
  let calls = 0;
  const r1 = fakeResolver({}, { nxdomain: true });
  const mx = r1.resolveMx;
  r1.resolveMx = async (n) => { calls++; return mx(n); };
  await lookalikeApi({ d: 'cacheado.com.br', resolver: r1 });
  const first = calls;
  await lookalikeApi({ d: 'cacheado.com.br', resolver: r1 });
  assert.strictEqual(calls, first);
  assert.ok(first > 60);
});

test('lookalikeApi: entradas inválidas e nomes curtos são 400', async () => {
  const resolver = fakeResolver({}, { nxdomain: true });
  for (const d of ['', '1.2.3.4', 'localhost', 'a.com', '<x>.com', 'semponto']) assert.strictEqual((await lookalikeApi({ d, resolver })).status, 400, d);
});

test('handleLookalike (Azure): limite de 6/min por IP e log sem o domínio consultado', async () => {
  const logs = [];
  let last;
  for (let i = 0; i < 7; i++) last = await handleLookalike({ d: '', ip: '8.8.4.4', log: (o) => logs.push(o) });
  assert.strictEqual(last.status, 429);
  const s = JSON.stringify(logs);
  assert.ok(!s.includes('8.8.4.4'));
  assert.ok(logs.every((l) => l.ev === 'lookalike'));
});

const freePort = () => new Promise((res) => { const s = net.createServer().listen(0, () => { const p = s.address().port; s.close(() => res(p)); }); });
let child, base_;
test.before(async () => {
  const port = await freePort();
  base_ = `http://127.0.0.1:${port}`;
  child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], { env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', STATUS_FETCH: '0', TURNSTILE_SITE_KEY: '', TURNSTILE_SECRET_KEY: '' } });
  await new Promise((res, rej) => { child.stdout.on('data', (d) => { if (String(d).includes('"ev":"start"')) res(); }); child.on('error', rej); setTimeout(() => rej(new Error('servidor não iniciou')), 5000); });
});
test.after(() => child.kill());

test('servidor: /api/lookalike valida, limita (6/min) e serve a página e o script', async () => {
  assert.strictEqual((await fetch(`${base_}/api/lookalike?d=1.2.3.4`)).status, 400);
  assert.strictEqual((await fetch(`${base_}/api/lookalike`, { method: 'POST' })).status, 405);
  const p = await fetch(`${base_}/dominios-parecidos`);
  assert.strictEqual(p.status, 200);
  assert.match(await p.text(), /id="lform"/);
  const j = await fetch(`${base_}/dominios-parecidos.js`);
  assert.strictEqual(j.status, 200);
  assert.match(j.headers.get('content-type'), /javascript/);
  let last;
  for (let i = 0; i < 6; i++) last = await fetch(`${base_}/api/lookalike?d=x`);
  assert.strictEqual(last.status, 429);
});

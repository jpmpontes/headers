'use strict';
const test = require('node:test');
const assert = require('node:assert');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { fakeResolver } = require('./helpers');
const { mailDomApi, cleanDomain, parseSpf, parseDmarc } = require('../src/maildom');
const { handleMailDom } = require('../swa/api/src/lib/handler');

const T = {
  'TXT bom.example': ['v=spf1 include:_spf.x.example -all', 'google-site-verification=abc'],
  'TXT _dmarc.bom.example': ['v=DMARC1; p=reject; pct=50; rua=mailto:d@bom.example'],
  'MX bom.example': [{ exchange: 'mx.bom.example', priority: 10 }],
  'A bom.example': ['9.9.9.9'],
  'TXT fraco.example': ['v=spf1 +all'],
  'A fraco.example': ['9.9.9.9'],
  'TXT nomail.example': ['v=spf1 -all'],
  'MX nomail.example': [{ exchange: '', priority: 0 }],
};

test('cleanDomain: aceita domínios, recusa IPs, nomes internos e lixo', () => {
  assert.strictEqual(cleanDomain(' Bom.Example. '), 'bom.example');
  for (const x of ['', '1.2.3.4', 'localhost', 'servidor.local', 'a b.com', 'x'.repeat(300) + '.com', '<script>.com', 'semponto', 'a..com']) assert.strictEqual(cleanDomain(x), '', x);
});

test('parseSpf e parseDmarc', () => {
  assert.deepStrictEqual(parseSpf(['v=spf1 a mx ~all']), { presente: true, politica: 'softfail', multiplos: false });
  assert.strictEqual(parseSpf(['v=spf1 +all']).politica, 'pass');
  assert.strictEqual(parseSpf(['v=spf1 redirect=_spf.x.example']).politica, 'redirect');
  assert.strictEqual(parseSpf(['v=spf1 -all', 'v=spf1 ~all']).multiplos, true);
  assert.strictEqual(parseSpf(['outra coisa']).presente, false);
  assert.deepStrictEqual(parseDmarc(['v=DMARC1; p=quarantine; rua=mailto:a@b.example']), { presente: true, politica: 'quarantine', pct: 100, relatorios: true });
  assert.strictEqual(parseDmarc(['v=DMARC1; p=none; pct=10']).pct, 10);
  assert.strictEqual(parseDmarc(['v=spf1 -all']).presente, false);
});

test('mailDomApi: domínio com SPF/DMARC/MX, permissivo, sem e-mail (null MX) e inexistente', async () => {
  const resolver = fakeResolver(T, { nxdomain: true });
  const r = await mailDomApi({ d: 'bom.example,fraco.example,nomail.example', resolver });
  assert.strictEqual(r.status, 200);
  const by = Object.fromEntries(r.body.dominios.map((d) => [d.dominio, d]));
  by['nao-existe.example'] = (await mailDomApi({ d: 'nao-existe.example', resolver })).body.dominios[0];
  assert.strictEqual(by['bom.example'].existe, true);
  assert.deepStrictEqual(by['bom.example'].spf, { presente: true, politica: 'fail', multiplos: false });
  assert.strictEqual(by['bom.example'].dmarc.politica, 'reject');
  assert.strictEqual(by['bom.example'].dmarc.pct, 50);
  assert.strictEqual(by['bom.example'].mx.presente, true);
  assert.strictEqual(by['fraco.example'].spf.politica, 'pass');
  assert.strictEqual(by['fraco.example'].dmarc.presente, false);
  assert.strictEqual(by['nomail.example'].mx.semEmail, true);
  assert.strictEqual(by['nomail.example'].mx.presente, false);
  assert.strictEqual(by['nao-existe.example'].existe, false);
});

test('mailDomApi: máximo de 3 domínios, sem repetidos; entrada inválida é 400; falha de DNS vira "desconhecido"', async () => {
  const resolver = fakeResolver(T);
  const r = await mailDomApi({ d: 'bom.example,BOM.example,fraco.example,nomail.example,quarto.example', resolver });
  assert.strictEqual(r.body.dominios.length, 3);
  assert.strictEqual((await mailDomApi({ d: '1.2.3.4,<x>', resolver })).status, 400);
  assert.strictEqual((await mailDomApi({ resolver })).status, 400);
  const falha = await mailDomApi({ d: 'x.example', resolver: fakeResolver({ 'TXT x.example': 'SERVFAIL', 'TXT _dmarc.x.example': 'SERVFAIL', 'MX x.example': 'SERVFAIL', 'A x.example': 'SERVFAIL', 'AAAA x.example': 'SERVFAIL' }) });
  assert.strictEqual(falha.body.dominios[0].existe, null);
  assert.strictEqual(falha.body.dominios[0].spf.desconhecido, true);
});

test('handleMailDom (Azure): limite de 30/min por IP e log sem os domínios consultados', async () => {
  const logs = [];
  let last;
  for (let i = 0; i < 31; i++) last = await handleMailDom({ d: '', ip: '9.9.9.9', log: (o) => logs.push(o) });
  assert.strictEqual(last.status, 429);
  const s = JSON.stringify(logs);
  assert.ok(!s.includes('9.9.9.9'));
  assert.ok(logs.every((l) => l.ev === 'maildom'));
});

const freePort = () => new Promise((res) => { const s = net.createServer().listen(0, () => { const p = s.address().port; s.close(() => res(p)); }); });
let child, base;
test.before(async () => {
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], { env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', STATUS_FETCH: '0', TURNSTILE_SITE_KEY: '', TURNSTILE_SECRET_KEY: '' } });
  await new Promise((res, rej) => { child.stdout.on('data', (d) => { if (String(d).includes('"ev":"start"')) res(); }); child.on('error', rej); setTimeout(() => rej(new Error('servidor não iniciou')), 5000); });
});
test.after(() => child.kill());

test('servidor: /api/maildom valida entrada; páginas e scripts da análise de e-mail são servidos', async () => {
  const bad = await fetch(`${base}/api/maildom?d=1.2.3.4`);
  assert.strictEqual(bad.status, 400);
  assert.match(bad.headers.get('cache-control'), /no-store/);
  assert.strictEqual((await fetch(`${base}/api/maildom`, { method: 'POST' })).status, 405);
  const p = await fetch(`${base}/analisar-email`);
  assert.strictEqual(p.status, 200);
  assert.match(await p.text(), /id="hdr"/);
  for (const f of ['/analisar-email.js', '/emailhdr.js']) {
    const j = await fetch(base + f);
    assert.strictEqual(j.status, 200, f);
    assert.match(j.headers.get('content-type'), /javascript/);
  }
});

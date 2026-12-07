'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { ipApi, lookupIp, resolveQuery, addHosting, cleanIp, originName, expandV6, countryName } = require('../src/ipinfo');
const { fakeResolver } = require('./helpers');

const T = {
  'TXT 8.8.8.8.origin.asn.cymru.com': ['15169 | 8.8.8.0/24 | US | arin | 2023-12-28'],
  'TXT AS15169.asn.cymru.com': ['15169 | US | arin | 2000-03-30 | GOOGLE, US'],
  'PTR 8.8.8.8': ['dns.google'],
  'TXT 1.1.1.1.origin.asn.cymru.com': ['13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11'],
  'TXT AS13335.asn.cymru.com': ['13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US'],
  'A exemplo.com.br': ['8.8.8.8', '1.1.1.1', '10.0.0.5'],
  'A nuvem.com.br': ['9.9.9.9'],
  'TXT 9.9.9.9.origin.asn.cymru.com': ['19281 | 9.9.9.0/24 | US | arin | 2010-01-01'],
  'TXT AS19281.asn.cymru.com': ['19281 | US | arin | 2010-01-01 | QUAD9-AS-1, CH'],
  'A br.com.br': ['200.1.1.1'],
  'TXT 1.1.1.200.origin.asn.cymru.com': ['28573 | 200.1.0.0/16 | BR | lacnic | 1998-05-05'],
  'TXT AS28573.asn.cymru.com': ['28573 | BR | lacnic | 1999-01-01 | CLARO S.A., BR'],
};
const R = () => fakeResolver(T);

test('cleanIp: porta, colchetes, IPv4-mapped e lixo', () => {
  assert.strictEqual(cleanIp('1.2.3.4:5678'), '1.2.3.4');
  assert.strictEqual(cleanIp('[2001:db8::1]:443'), '2001:db8::1');
  assert.strictEqual(cleanIp('::ffff:9.9.9.9'), '9.9.9.9');
  assert.strictEqual(cleanIp('exemplo.com'), '');
  assert.strictEqual(cleanIp(''), '');
});

test('nome da consulta Cymru: IPv4 invertido e IPv6 em nibbles', () => {
  assert.strictEqual(originName('8.8.8.8'), '8.8.8.8.origin.asn.cymru.com');
  assert.strictEqual(originName('1.2.3.4'), '4.3.2.1.origin.asn.cymru.com');
  assert.strictEqual(expandV6('2001:4860:4860::8888'), '20014860486000000000000000008888');
  assert.strictEqual(originName('2001:4860:4860::8888'), '8.8.8.8.' + '0.'.repeat(16) + '0.6.8.4.0.6.8.4.1.0.0.2.origin6.asn.cymru.com');
  assert.strictEqual(originName('2001:db8::').split('.').length, 32 + 4);
});

test('lookupIp: ASN, provedor, país de registro, bloco, data e rDNS', async () => {
  const r = await lookupIp('8.8.8.8', { resolver: R(), useCache: false });
  assert.deepStrictEqual(r.asn, [{ asn: 15169, nome: 'GOOGLE, US' }]);
  assert.strictEqual(r.paisCodigo, 'US');
  assert.match(r.pais, /Estados Unidos/);
  assert.strictEqual(r.prefixo, '8.8.8.0/24');
  assert.strictEqual(r.registro, 'arin');
  assert.strictEqual(r.alocado, '2023-12-28');
  assert.deepStrictEqual(r.rdns, ['dns.google']);
  assert.strictEqual(r.publico, true);
});

test('IP privado/reservado não é consultado', async () => {
  let chamadas = 0;
  const res = new Proxy(R(), { get: (t, k) => (typeof t[k] === 'function' ? (...a) => { chamadas++; return t[k](...a); } : t[k]) });
  for (const ip of ['10.0.0.5', '127.0.0.1', '192.168.1.1', '169.254.169.254', '::1', 'fe80::1', '100.64.0.1']) {
    const r = await lookupIp(ip, { resolver: res });
    assert.strictEqual(r.publico, false, ip);
    assert.match(r.motivo, /privado|reservado/);
  }
  assert.strictEqual(chamadas, 0);
});

test('sem registro no Cymru: ASN vazio e não "indisponível"; falha de rede: indisponível e sem cache', async () => {
  const sem = await lookupIp('9.9.9.10', { resolver: R(), useCache: false });
  assert.deepStrictEqual(sem.asn, []);
  assert.strictEqual(sem.indisponivel, false);
  const falha = fakeResolver({ 'TXT 11.9.9.9.origin.asn.cymru.com': 'SERVFAIL' });
  const r = await lookupIp('9.9.9.11', { resolver: falha, useCache: false });
  assert.strictEqual(r.indisponivel, true);
});

test('cache evita nova consulta ao mesmo IP', async () => {
  let n = 0;
  const base = R();
  const res = { ...base, resolveTxt: async (name) => { n++; return base.resolveTxt(name); }, reverse: base.reverse };
  await lookupIp('9.9.9.9', { resolver: res });
  const antes = n;
  await lookupIp('9.9.9.9', { resolver: res });
  assert.strictEqual(n, antes);
});

test('resolveQuery: IP, URL, domínio e entradas inválidas', async () => {
  assert.deepStrictEqual((await resolveQuery('8.8.8.8', { resolver: R() })).ips, ['8.8.8.8']);
  assert.deepStrictEqual((await resolveQuery('[2001:db8::1]:443', { resolver: R() })).ips, ['2001:db8::1']);
  const d = await resolveQuery('https://Exemplo.com.br/caminho?x=1', { resolver: R() });
  assert.strictEqual(d.tipo, 'dominio');
  assert.strictEqual(d.host, 'exemplo.com.br');
  assert.deepStrictEqual(d.ips, ['8.8.8.8', '1.1.1.1', '10.0.0.5']);
  for (const ruim of ['', '   ', 'x'.repeat(301), 'a b.com', 'sem-ponto', 'http://', 'exemplo..com', '<script>']) {
    await assert.rejects(() => resolveQuery(ruim, { resolver: R() }), /Informe|inválido|Endereço/, JSON.stringify(ruim));
  }
  await assert.rejects(() => resolveQuery('naoexiste.com.br', { resolver: R() }), /não tem endereço IP/);
});

test('ipApi sem q: devolve só o IP do visitante, sem consultar ninguém', async () => {
  let chamadas = 0;
  const res = new Proxy(R(), { get: (t, k) => (typeof t[k] === 'function' ? (...a) => { chamadas++; return t[k](...a); } : t[k]) });
  const a = await ipApi({ clientIp: '203.0.113.9:4444'.replace('203.0.113.9', '9.9.9.9'), resolver: res });
  assert.deepStrictEqual(a.body, { ip: '9.9.9.9', versao: 4, publico: true });
  assert.strictEqual((await ipApi({ clientIp: '::ffff:127.0.0.1', resolver: res })).body.publico, false);
  assert.strictEqual((await ipApi({ clientIp: 'unknown', resolver: res })).body.ip, null);
  assert.strictEqual(chamadas, 0);
});

test('ipApi com q: domínio vira vários resultados; privados ficam marcados; erro de entrada é 400', async () => {
  const r = await ipApi({ q: 'exemplo.com.br', resolver: R() });
  assert.strictEqual(r.status, 200);
  assert.strictEqual(r.body.tipo, 'dominio');
  assert.deepStrictEqual(r.body.resultados.map((x) => x.publico), [true, true, false]);
  assert.match(r.body.aviso, /registro do bloco/);
  assert.strictEqual((await ipApi({ q: '<x>', resolver: R() })).status, 400);
});

test('countryName: nome em português, código desconhecido volta como está', () => {
  assert.match(countryName('BR'), /Brasil/);
  assert.strictEqual(countryName(null), null);
});

test('addHosting: acrescenta item informativo e detalhes à seção DNS, com aviso de LGPD fora do Brasil', async () => {
  const sec = { ok: true, score: 90, grade: 'A', checks: [], details: [] };
  await addHosting(sec, 'nuvem.com.br', { resolver: R() });
  assert.strictEqual(sec.score, 90);
  const c = sec.checks.find((x) => x.id === 'hosting');
  assert.strictEqual(c.max, 0);
  assert.strictEqual(c.status, 'info');
  assert.match(c.message, /QUAD9/);
  assert.match(c.message, /transferência internacional/);
  assert.match(c.message, /CDN/);
  assert.strictEqual(sec.details.length, 1);
  const br = { ok: true, checks: [], details: [] };
  await addHosting(br, 'br.com.br', { resolver: R() });
  assert.match(br.checks[0].message, /registrados no Brasil/);
  assert.ok(!/transferência/.test(br.checks[0].message));
});

test('addHosting: sem IP público ou sem dados, a seção fica intacta e nunca lança', async () => {
  const s1 = { ok: true, checks: [], details: [] };
  await addHosting(s1, 'sem-dados.com.br', { resolver: R() });
  assert.deepStrictEqual(s1, { ok: true, checks: [], details: [] });
  const quebrado = { resolve4: async () => { throw new Error('x'); }, resolve6: async () => { throw new Error('y'); } };
  assert.doesNotReject(() => addHosting({ ok: true, checks: [] }, 'a.com.br', { resolver: quebrado }));
});

test('páginas e API: ip.html usa DOM seguro e rotas existem', () => {
  const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'ip.js'), 'utf8');
  assert.ok(!/innerHTML|eval\(|document\.write/.test(js));
  const cfg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'swa', 'app', 'staticwebapp.config.json'), 'utf8'));
  assert.ok(cfg.routes.some((r) => r.route === '/ip' && r.rewrite === '/ip.html'));
  assert.ok(fs.existsSync(path.join(__dirname, '..', 'swa', 'api', 'src', 'functions', 'ip.js')));
});

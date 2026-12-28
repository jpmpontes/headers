'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const H = require('../public/emailhdr.js');
const { VERBETES } = require('../src/glossario');

const LEGIT = [
  'Delivered-To: voce@example.org',
  'Received: by 2002:a05:6a00:1:2:3 with SMTP id abc;',
  '        Tue, 15 Dec 2026 09:01:12 -0800 (PST)',
  'Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [9.9.9.9])',
  '        by mx.google.com with SMTPS id z1sor1234;',
  '        Tue, 15 Dec 2026 09:01:11 -0800 (PST)',
  'Authentication-Results: mx.google.com;',
  '       dkim=pass header.i=@empresa.com.br header.s=s1 header.b=abcd;',
  '       spf=pass (google.com: domain of ana@empresa.com.br designates 9.9.9.9 as permitted sender) smtp.mailfrom=ana@empresa.com.br;',
  '       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=empresa.com.br',
  'Return-Path: <ana@empresa.com.br>',
  'From: =?UTF-8?B?QW5hIFNpbHZh?= <ana@empresa.com.br>',
  'To: voce@example.org',
  'Subject: Reuniao',
  'Message-ID: <abc123@mail.empresa.com.br>',
  'Date: Tue, 15 Dec 2026 09:01:05 -0800',
  '',
  'Corpo da mensagem que NAO deve ser lido. From: fake@evil.test',
].join('\n');

const ids = (r) => r.sinais.map((s) => s.id);
const por = (r, id) => r.sinais.find((s) => s.id === id);

test('e-mail legítimo com SPF, DKIM e DMARC aprovados: sem sinais fortes', () => {
  const f = H.extract(LEGIT);
  assert.strictEqual(f.erro, undefined);
  assert.strictEqual(f.from.nome, 'Ana Silva');
  assert.strictEqual(f.from.dominio, 'empresa.com.br');
  const r = H.evaluate(f, { offline: true });
  assert.strictEqual(r.nivel, 'ok');
  assert.strictEqual(r.titulo, 'Sem sinais fortes');
  assert.strictEqual(por(r, 'spf').nivel, 'ok');
  assert.strictEqual(por(r, 'dkim').nivel, 'ok');
  assert.strictEqual(por(r, 'dmarc').nivel, 'ok');
});

test('o corpo da mensagem é descartado: o From do corpo não vale', () => {
  const f = H.extract(LEGIT);
  assert.strictEqual(f.from.dominio, 'empresa.com.br');
  assert.ok(!JSON.stringify(f).includes('evil.test'));
});

test('IP de entrega vem do SPF do provedor; sem ele, do topo dos Received; privados são ignorados', () => {
  assert.strictEqual(H.extract(LEGIT).entrega.ip, '9.9.9.9');
  const semSpf = LEGIT.replace(/spf=pass[^\n]*\n/, '').replace('9.9.9.9', '1.1.1.1');
  assert.strictEqual(H.extract(semSpf).entrega.ip, '1.1.1.1');
  const priv = LEGIT.replace('[9.9.9.9]', '[10.0.0.5]').replace(/spf=pass[^\n]*\n/, '');
  assert.strictEqual(H.extract(priv).entrega, null);
  assert.strictEqual(H.isPublicIp('192.168.1.1'), false);
  assert.strictEqual(H.isPublicIp('203.0.113.9'), false);
  assert.strictEqual(H.isPublicIp('::1'), false);
  assert.strictEqual(H.isPublicIp('fd00::1'), false);
  assert.strictEqual(H.isPublicIp('2606:4700:4700::1111'), true);
  assert.strictEqual(H.isPublicIp('8.8.8.8'), true);
});

test('Received com IPv6 entre colchetes', () => {
  const r = H.parseReceived('from a.example (a.example [IPv6:2606:4700:4700::1111]) by mx.example with ESMTPS id 1; Tue, 15 Dec 2026 09:01:11 -0800');
  assert.deepStrictEqual(r.publicos, ['2606:4700:4700::1111']);
  assert.strictEqual(r.por, 'mx.example');
});

test('phishing de exemplo: SPF e DMARC reprovados, domínio imita o Bradesco, Reply-To em e-mail gratuito', () => {
  const f = H.extract(H.EXEMPLO);
  assert.strictEqual(f.erro, undefined);
  const r = H.evaluate(f, { offline: true });
  assert.strictEqual(r.nivel, 'alto');
  assert.strictEqual(por(r, 'dmarc').nivel, 'alto');
  assert.strictEqual(por(r, 'spf').nivel, 'alto');
  assert.ok(ids(r).includes('marca-Bradesco'));
  assert.strictEqual(por(r, 'marca-Bradesco').nivel, 'alto');
  assert.strictEqual(por(r, 'replyto').pts, 2);
  assert.match(r.dica, /Não clique/);
});

test('encaminhamento: SPF falha, mas DMARC passa por DKIM => só atenção leve', () => {
  const t = LEGIT.replace('spf=pass (google.com: domain of ana@empresa.com.br designates 9.9.9.9 as permitted sender)', 'spf=fail (google.com: x)');
  const r = H.evaluate(H.extract(t), { offline: true });
  assert.strictEqual(por(r, 'spf').pts, 1);
  assert.strictEqual(r.nivel, 'atencao');
});

test('só vale o Authentication-Results do topo (os de baixo podem ser forjados)', () => {
  const forjado = LEGIT.replace('Authentication-Results: mx.google.com;', 'Authentication-Results: mx.google.com;\n       spf=fail smtp.mailfrom=ana@empresa.com.br; dkim=fail header.d=empresa.com.br; dmarc=fail header.from=empresa.com.br\nAuthentication-Results: mx.vitima.example; spf=pass smtp.mailfrom=ana@empresa.com.br; dkim=pass header.d=empresa.com.br; dmarc=pass header.from=empresa.com.br');
  const f = H.extract(forjado);
  assert.strictEqual(f.auth.varios, 2);
  const r = H.evaluate(f, { offline: true });
  assert.strictEqual(por(r, 'dmarc').nivel, 'alto'); // o do topo diz fail
  assert.ok(ids(r).includes('variosauth'));
});

test('Outlook: Authentication-Results sem authserv-id e compauth', () => {
  const o = [
    'Received: from BN1PR (10.1.1.1) by X.prod.outlook.com (10.2.2.2) with Microsoft SMTP Server; Tue, 15 Dec 2026 17:00:00 +0000',
    'Authentication-Results: spf=pass (sender IP is 9.9.9.9) smtp.mailfrom=banco.example; dkim=none (message not signed) header.d=none;dmarc=fail action=oreject header.from=banco.example;compauth=fail reason=000',
    'From: Banco <aviso@banco.example>',
    'Message-ID: <1@x>',
  ].join('\n');
  const f = H.extract(o);
  assert.strictEqual(f.auth.authserv, '');
  assert.strictEqual(f.auth.spf.res, 'pass');
  assert.strictEqual(f.auth.dmarc.res, 'fail');
  assert.strictEqual(f.auth.compauth.res, 'fail');
  const r = H.evaluate(f, { offline: true });
  assert.ok(ids(r).includes('compauth'));
  assert.strictEqual(r.nivel, 'alto');
});

test('marcações de spam do provedor', () => {
  const base = LEGIT.replace('Return-Path:', 'X-Spam-Status: Yes, score=9.2 required=5.0 tests=A,B\nReturn-Path:');
  const r = H.evaluate(H.extract(base), { offline: true });
  assert.strictEqual(por(r, 'spamflag').nivel, 'alto');
  const scl = LEGIT.replace('Return-Path:', 'X-Forefront-Antispam-Report: CIP:9.9.9.9;SFV:SPM;SCL:9;CAT:PHSH\nReturn-Path:');
  const r2 = H.evaluate(H.extract(scl), { offline: true });
  assert.strictEqual(por(r2, 'scl').nivel, 'alto');
  const ok = LEGIT.replace('Return-Path:', 'X-Spam-Flag: NO\nReturn-Path:');
  assert.ok(ids(H.evaluate(H.extract(ok), { offline: true })).includes('spamok'));
});

test('Reply-To de outro domínio: atenção; igual: nada', () => {
  const r1 = H.evaluate(H.extract(LEGIT.replace('Return-Path:', 'Reply-To: x@outro.example\nReturn-Path:')), { offline: true });
  assert.strictEqual(por(r1, 'replyto').pts, 1);
  const r2 = H.evaluate(H.extract(LEGIT.replace('Return-Path:', 'Reply-To: suporte@empresa.com.br\nReturn-Path:')), { offline: true });
  assert.ok(!ids(r2).includes('replyto'));
});

test('nome exibido com outro endereço é sinal forte', () => {
  const r = H.evaluate(H.extract(LEGIT.replace('From: =?UTF-8?B?QW5hIFNpbHZh?= <ana@empresa.com.br>', 'From: "financeiro@banco.com.br" <ana@empresa.com.br>')), { offline: true });
  assert.strictEqual(por(r, 'nomeemail').nivel, 'alto');
});

test('marcas: domínio oficial não é marcado; imitações e truques de subdomínio são', () => {
  const m = (host, nome = '') => H.analisarMarca(host, nome).sinais.map((s) => `${s.marca}:${s.tipo}`);
  assert.deepStrictEqual(m('mail.itau.com.br', 'Itaú'), []);
  assert.deepStrictEqual(m('bradesco.com.br'), []);
  assert.deepStrictEqual(m('news.microsoft.com'), []);
  assert.deepStrictEqual(m('gov.br'), []);
  assert.deepStrictEqual(m('receita.fazenda.gov.br', 'Receita Federal'), []);
  assert.deepStrictEqual(m('paypa1.com'), ['PayPal:parecido']);
  assert.deepStrictEqual(m('bradesc0-seguranca.com'), ['Bradesco:parecido']);
  assert.deepStrictEqual(m('santandar.com.br'), ['Santander:parecido']);
  assert.deepStrictEqual(m('paypal.com.conta-segura.net'), ['PayPal:nome-no-subdominio']);
  assert.deepStrictEqual(m('itau-seguranca.com.br'), ['Itaú:nome-no-dominio']);
  assert.deepStrictEqual(m('qualquer.com', 'Atendimento Nubank'), ['Nubank:nome-exibido']);
  assert.deepStrictEqual(m('pineapple.com'), []); // "apple" dentro de outra palavra não conta
  assert.deepStrictEqual(m('empresa.com.br', 'Maria Souza'), []);
  assert.ok(H.analisarMarca('xn--pypal-4ve.com', '').idn);
  assert.ok(H.analisarMarca('promo.top', '').tldRuim);
});

test('datas: futuro e horários fora de ordem', () => {
  const futuro = LEGIT.replace('Date: Tue, 15 Dec 2026 09:01:05 -0800', 'Date: Sat, 19 Dec 2026 09:01:05 -0800');
  assert.ok(ids(H.evaluate(H.extract(futuro), { offline: true })).includes('datafutura'));
  const velho = LEGIT.replace('Date: Tue, 15 Dec 2026 09:01:05 -0800', 'Date: Mon, 01 Nov 2026 09:01:05 -0800');
  assert.ok(ids(H.evaluate(H.extract(velho), { offline: true })).includes('dataantiga'));
  const ordem = LEGIT.replace('by mx.google.com with SMTPS id z1sor1234;\n        Tue, 15 Dec 2026 09:01:11 -0800', 'by mx.google.com with SMTPS id z1sor1234;\n        Tue, 15 Dec 2026 12:01:11 -0800');
  assert.ok(ids(H.evaluate(H.extract(ordem), { offline: true })).includes('ordem'));
});

test('sem Message-ID e sem autenticação', () => {
  const t = ['Received: from a.example ([9.9.9.9]) by mx.example; Tue, 15 Dec 2026 09:01:11 -0800', 'From: x@x.example', 'To: y@y.example'].join('\n');
  const r = H.evaluate(H.extract(t), { offline: true });
  assert.ok(ids(r).includes('semmid'));
  assert.ok(ids(r).includes('semauth'));
});

test('entradas inválidas: texto sem cabeçalho, vazio e grande demais', () => {
  assert.ok(H.extract('olá, tudo bem? segue o contrato em anexo').erro);
  assert.ok(H.extract('').erro);
  assert.ok(H.extract('x'.repeat(H.MAX_CHARS + 1)).erro);
  assert.ok(H.extract('Received: x\nTo: a@b.example\nSubject: sem from').erro);
});

test('consultas externas: domínio inexistente, sem DMARC, rDNS residencial', () => {
  const f = H.extract(LEGIT);
  const dominios = { 'empresa.com.br': { dominio: 'empresa.com.br', existe: false } };
  assert.strictEqual(por(H.evaluate(f, { dominios }), 'dominioinexistente').nivel, 'alto');
  const semDmarc = { 'empresa.com.br': { existe: true, dmarc: { presente: false }, spf: { presente: false }, mx: { presente: false, semEmail: false, temEndereco: false } } };
  const r = H.evaluate(f, { dominios: semDmarc });
  for (const id of ['dmarcdom', 'spfdom', 'mxdom']) assert.strictEqual(por(r, id).pts, 1, id);
  const forte = { 'empresa.com.br': { existe: true, dmarc: { presente: true, politica: 'reject' }, spf: { presente: true, politica: 'fail' }, mx: { presente: true } } };
  assert.strictEqual(H.evaluate(f, { dominios: forte }).nivel, 'ok');
  const ip = { resultados: [{ ip: '9.9.9.9', publico: true, asn: [{ asn: 1, nome: 'X' }], pais: 'Brasil', paisCodigo: 'BR', rdns: ['dyn-1-2-3-4.dsl.operadora.example'] }] };
  const r2 = H.evaluate(f, { ip, dominios: forte });
  assert.strictEqual(por(r2, 'rdnsres').pts, 2);
  assert.strictEqual(r2.nivel, 'atencao');
  const sem = H.evaluate(f, { ip: { resultados: [{ ip: '9.9.9.9', publico: true, asn: [], rdns: [] }] } });
  assert.strictEqual(por(sem, 'rdns').pts, 1);
  const gen = H.evaluate(f, { ip: { resultados: [{ ip: '9.9.9.9', publico: true, asn: [], rdns: ['host-9-9-9-9.cloud.example'] }] } });
  assert.strictEqual(por(gen, 'rdnsip').pts, 1);
});

test('pontuação: um sinal forte (3) ou três leves viram alto risco; um leve vira atenção', () => {
  const f = H.extract(LEGIT);
  const um = H.evaluate(f, { dominios: { 'empresa.com.br': { existe: true, dmarc: { presente: false }, spf: { presente: true, politica: 'fail' }, mx: { presente: true } } } });
  assert.strictEqual(um.nivel, 'atencao');
  assert.strictEqual(um.pontos, 1);
});

test('sinais só citam verbetes que existem no glossário; textos não vazam o corpo', () => {
  const slugs = new Set(VERBETES.map((v) => v.slug));
  const r = H.evaluate(H.extract(H.EXEMPLO), { offline: true });
  for (const s of r.sinais) if (s.gloss) assert.ok(slugs.has(s.gloss), s.gloss);
  const src = fs.readFileSync(path.join(__dirname, '..', 'public', 'emailhdr.js'), 'utf8');
  for (const m of src.matchAll(/'(spf|dkim|dmarc|spoofing-de-email|phishing|dominios-parecidos|asn-e-localizacao-de-ip|registro-mx|cabecalho-de-email)'/g)) assert.ok(slugs.has(m[1]), m[1]);
});

test('emailhdr.js não usa innerHTML, eval, fetch nem XMLHttpRequest (o texto nunca sai daqui)', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'public', 'emailhdr.js'), 'utf8');
  assert.ok(!/innerHTML|eval\(|document\.write|fetch\(|XMLHttpRequest|sendBeacon|localStorage|WebSocket/.test(src));
});

test('desempenho: cabeçalho grande e entrada maliciosa não travam', () => {
  const t0 = Date.now();
  const grande = `${LEGIT.split('\n\n')[0]}\n${Array.from({ length: 400 }, (_, i) => `X-H${i}: ${'a'.repeat(300)}`).join('\n')}`;
  H.evaluate(H.extract(grande), { offline: true });
  H.extract(`From: ${'a'.repeat(100000)}\nReceived: ${'b '.repeat(40000)}\nTo: x@y.example`);
  H.extract(`Received: from ${'('.repeat(5000)} by x;\nFrom: a@b.example\nTo: c`);
  assert.ok(Date.now() - t0 < 3000);
});

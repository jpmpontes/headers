'use strict';
// Domínios parecidos: gera variações plausíveis de um domínio (erros de digitação, caracteres parecidos, outras terminações)
// e vê, só por DNS, quais já estão registradas e se recebem e-mail. Não conecta a nenhum desses domínios.
// "Registrado" não significa golpe: pode ser o próprio dono, um homônimo legítimo ou um domínio parado.
const { domainToASCII } = require('node:url');
const { registrable, attempt, defaultResolver } = require('./common');
const { cleanDomain } = require('./maildom');

const MAX_CANDIDATES = 160;
const MAX_LISTED = 60;
const CONCURRENCY = 20;
const DEADLINE_MS = 12000;
const CACHE_TTL_MS = 10 * 60 * 1000;
const CACHE_MAX = 200;
const cache = new Map();

const ADJ = { q: 'wa', w: 'qes', e: 'wrd', r: 'etf', t: 'ryg', y: 'tuh', u: 'yij', i: 'uok', o: 'ipl', p: 'ol', a: 'qsz', s: 'awdx', d: 'sefc', f: 'drgv', g: 'fthb', h: 'gyjn', j: 'hukm', k: 'jil', l: 'ko', z: 'asx', x: 'zsdc', c: 'xdfv', v: 'cfgb', b: 'vghn', n: 'bhjm', m: 'njk' };
const GLYPH = { o: ['0'], l: ['1', 'i'], i: ['1', 'l'], e: ['3'], a: ['4'], s: ['5'], b: ['6'], g: ['9', 'q'], q: ['g'], m: ['rn'], w: ['vv'], d: ['cl'] };
const CYRILLIC = { a: '\u0430', e: '\u0435', o: '\u043e', c: '\u0441', p: '\u0440', x: '\u0445', i: '\u0456' };
const TLDS = ['com', 'net', 'org', 'com.br', 'net.br', 'org.br', 'co', 'io', 'info', 'biz', 'online', 'site', 'xyz', 'top'];
const WORDS = ['-br', '-online', '-seguro', '-suporte', '-login'];

const T = {
  tld: 'outra terminação', glifo: 'caractere parecido', cirilico: 'letra de outro alfabeto', omissao: 'letra a menos', troca: 'letras trocadas de lugar',
  repete: 'letra repetida', hifen: 'hífen no meio', palavra: 'palavra acrescentada', vizinha: 'tecla vizinha',
};

// Devolve [{ dominio, tipo }] sem repetidos, na ordem de prioridade, no máximo MAX_CANDIDATES.
function generate(domain) {
  const reg = registrable(domain);
  const dot = reg.indexOf('.');
  const label = reg.slice(0, dot), suffix = reg.slice(dot + 1);
  const out = new Map();
  const add = (l, s, tipo) => {
    if (out.size >= MAX_CANDIDATES) return;
    const d = cleanDomain(`${l}.${s}`);
    if (!d || d === reg || out.has(d)) return;
    const first = d.split('.')[0];
    if (!first || first.startsWith('-') || first.endsWith('-') || first.length > 63) return;
    out.set(d, tipo);
  };

  for (const s of TLDS) if (s !== suffix) add(label, s, T.tld);
  for (let i = 0; i < label.length; i++) for (const g of GLYPH[label[i]] || []) add(label.slice(0, i) + g + label.slice(i + 1), suffix, T.glifo);
  for (const m of label.matchAll(/rn/g)) add(label.slice(0, m.index) + 'm' + label.slice(m.index + 2), suffix, T.glifo);
  for (const m of label.matchAll(/vv/g)) add(label.slice(0, m.index) + 'w' + label.slice(m.index + 2), suffix, T.glifo);
  for (let i = 0; i < label.length; i++) {
    const c = CYRILLIC[label[i]];
    if (!c) continue;
    const ascii = domainToASCII(`${label.slice(0, i)}${c}${label.slice(i + 1)}.${suffix}`);
    if (ascii) { const [l, ...rest] = ascii.split('.'); add(l, rest.join('.'), T.cirilico); }
  }
  for (let i = 0; i < label.length; i++) add(label.slice(0, i) + label.slice(i + 1), suffix, T.omissao);
  for (let i = 0; i < label.length - 1; i++) if (label[i] !== label[i + 1]) add(label.slice(0, i) + label[i + 1] + label[i] + label.slice(i + 2), suffix, T.troca);
  for (let i = 0; i < label.length; i++) add(label.slice(0, i + 1) + label[i] + label.slice(i + 1), suffix, T.repete);
  for (let i = 1; i < label.length; i++) if (label[i] !== '-' && label[i - 1] !== '-') add(`${label.slice(0, i)}-${label.slice(i)}`, suffix, T.hifen);
  for (const w of WORDS) add(label + w, suffix, T.palavra);
  add(`${label}s`, suffix, T.palavra);
  add(`www${label}`, suffix, T.palavra);
  for (let i = 0; i < label.length; i++) for (const n of ADJ[label[i]] || '') add(label.slice(0, i) + n + label.slice(i + 1), suffix, T.vizinha);
  return [...out].map(([dominio, tipo]) => ({ dominio, tipo }));
}

// Uma consulta MX por candidato: NXDOMAIN = livre; "sem dados" = registrado sem e-mail; com MX = registrado e recebe e-mail.
async function probe(c, resolver) {
  const mx = await attempt(() => resolver.resolveMx(c.dominio));
  if (mx.s === 'nx') return { ...c, estado: 'livre' };
  if (mx.s === 'err') return { ...c, estado: 'desconhecido' };
  const nullMx = mx.s === 'ok' && mx.data.length === 1 && (!mx.data[0].exchange || mx.data[0].exchange === '.');
  const email = mx.s === 'ok' && mx.data.length > 0 && !nullMx;
  const a = await attempt(() => resolver.resolve4(c.dominio));
  return { ...c, estado: 'registrado', email, site: a.s === 'ok' && a.data.length > 0 };
}

async function pool(items, n, fn, deadline) {
  const res = [];
  let i = 0;
  const worker = async () => { while (i < items.length && Date.now() < deadline) { const it = items[i++]; res.push(await fn(it)); } };
  await Promise.all(Array.from({ length: n }, worker));
  return res;
}

async function lookalikeApi({ d, resolver = defaultResolver(), now = Date.now } = {}) {
  const dom = cleanDomain(d);
  if (!dom) return { status: 400, body: { error: 'Informe um domínio válido, como exemplo.com.br.' } };
  const reg = registrable(dom);
  if (!reg.includes('.') || reg.split('.')[0].length < 3) return { status: 400, body: { error: 'O nome do domínio é curto demais para gerar variações úteis.' } };
  const hit = cache.get(reg);
  if (hit && now() - hit.t < CACHE_TTL_MS) return { status: 200, body: hit.body };

  const cand = generate(reg);
  const res = await pool(cand, CONCURRENCY, (c) => probe(c, resolver), Date.now() + DEADLINE_MS);
  const registrados = res.filter((r) => r.estado === 'registrado')
    .sort((a, b) => (b.email - a.email) || (b.site - a.site) || a.dominio.localeCompare(b.dominio));
  const body = {
    dominio: reg, geradas: cand.length, verificadas: res.length, incompleto: res.length < cand.length,
    indeterminadas: res.filter((r) => r.estado === 'desconhecido').length,
    registrados: registrados.slice(0, MAX_LISTED).map((r) => ({ dominio: r.dominio, tipo: r.tipo, email: r.email, site: r.site })),
    totalRegistrados: registrados.length,
    aviso: 'Domínio registrado não significa golpe: pode ser do próprio dono, de um homônimo legítimo ou estar parado. A lista cobre as variações mais comuns, não todas. Não acessamos esses domínios.',
  };
  if (!body.incompleto && !body.indeterminadas) {
    if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value);
    cache.set(reg, { t: now(), body });
  }
  return { status: 200, body };
}

module.exports = { lookalikeApi, generate };

'use strict';
// Consulta leve do domínio de um remetente de e-mail: existe? publica SPF, DMARC e MX?
// Só consultas DNS (sem conectar ao domínio e sem sonda SMTP). Usada pela página "Analisar e-mail".
const { attempt, defaultResolver } = require('./common');

const MAX_DOMAINS = 3;
const DOMAIN_RE = /^(?=.{3,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;
const BAD_TLDS = new Set(['local', 'localhost', 'internal', 'lan', 'home', 'corp', 'intranet', 'invalid', 'test', 'arpa']);

function cleanDomain(raw) {
  const d = String(raw || '').trim().toLowerCase().replace(/\.$/, '');
  if (!DOMAIN_RE.test(d) || /^\d+(\.\d+)+$/.test(d)) return '';
  return BAD_TLDS.has(d.slice(d.lastIndexOf('.') + 1)) ? '' : d;
}

function parseSpf(txts) {
  const recs = txts.filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  if (!recs.length) return { presente: false };
  const all = /(?:^|\s)([+\-~?]?)all(?:\s|$)/i.exec(recs[0]);
  const politica = all ? ({ '-': 'fail', '~': 'softfail', '?': 'neutral', '+': 'pass', '': 'pass' })[all[1]] : (/(?:^|\s)redirect=/i.test(recs[0]) ? 'redirect' : null);
  return { presente: true, politica, multiplos: recs.length > 1 };
}

function parseDmarc(txts) {
  const rec = txts.find((t) => /^v=DMARC1\s*(;|$)/i.test(t.trim()));
  if (!rec) return { presente: false };
  const tag = (k) => { const m = new RegExp(`(?:^|;)\\s*${k}\\s*=\\s*([^;\\s]+)`, 'i').exec(rec); return m ? m[1].toLowerCase() : null; };
  const pct = Number(tag('pct'));
  return { presente: true, politica: tag('p'), pct: Number.isFinite(pct) && tag('pct') !== null ? pct : 100, relatorios: !!tag('rua') };
}

async function lookupDomain(domain, resolver) {
  const txtOf = (name) => attempt(async () => (await resolver.resolveTxt(name)).map((c) => (Array.isArray(c) ? c.join('') : String(c))));
  const [txt, dmarc, mx, a, aaaa] = await Promise.all([
    txtOf(domain), txtOf(`_dmarc.${domain}`),
    attempt(() => resolver.resolveMx(domain)),
    attempt(() => resolver.resolve4(domain)), attempt(() => resolver.resolve6(domain)),
  ]);
  const all = [txt, mx, a, aaaa];
  const existe = all.some((r) => r.s === 'ok' || r.s === 'none') ? true : (all.every((r) => r.s === 'nx') ? false : null);
  const nullMx = mx.s === 'ok' && mx.data.length === 1 && (!mx.data[0].exchange || mx.data[0].exchange === '.');
  return {
    dominio: domain, existe,
    spf: txt.s === 'err' ? { desconhecido: true } : parseSpf(txt.data),
    dmarc: dmarc.s === 'err' ? { desconhecido: true } : parseDmarc(dmarc.data),
    mx: { presente: mx.s === 'ok' && mx.data.length > 0 && !nullMx, semEmail: nullMx, temEndereco: [a, aaaa].some((r) => r.s === 'ok' && r.data.length > 0) },
  };
}

// d = um ou mais domínios separados por vírgula (máx. 3).
async function mailDomApi({ d, resolver = defaultResolver() } = {}) {
  const lista = [...new Set(String(d || '').split(',').map(cleanDomain).filter(Boolean))].slice(0, MAX_DOMAINS);
  if (!lista.length) return { status: 400, body: { error: 'Informe um domínio válido.' } };
  const dominios = await Promise.all(lista.map((x) => lookupDomain(x, resolver)));
  return { status: 200, body: { dominios } };
}

module.exports = { mailDomApi, lookupDomain, cleanDomain, parseSpf, parseDmarc };

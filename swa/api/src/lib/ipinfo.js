'use strict';
// Consulta de IP: provedor (ASN), país de registro do bloco, prefixo e nome reverso (rDNS).
// Usa só consultas DNS, inclusive ao serviço público de mapeamento IP→ASN da Team Cymru. Não abre conexão com o IP consultado
// e não usa banco de geolocalização: o país é o do REGISTRO do bloco, não a posição física do equipamento.
const net = require('node:net');
const { isBlockedIP } = require('./ssrf');
const { mk, defaultResolver, attempt } = require('./common');

const CACHE_TTL_MS = 10 * 60 * 1000;
const CACHE_MAX = 1000;
const LOOKUP_TIMEOUT_MS = 5000;
const MAX_RESULTS = 6;
const cache = new Map();

const withTimeout = (p, ms) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('Tempo esgotado na consulta')), ms).unref())]);

// Remove colchetes, porta e prefixo IPv4-mapped; devolve '' se não sobrar um IP válido.
function cleanIp(raw) {
  let s = String(raw || '').trim();
  const v6 = /^\[([^\]]+)\](?::\d+)?$/.exec(s);
  if (v6) s = v6[1];
  else if (/^\d{1,3}(\.\d{1,3}){3}:\d+$/.test(s)) s = s.slice(0, s.lastIndexOf(':'));
  s = s.replace(/^::ffff:/i, '');
  return net.isIP(s) ? s : '';
}

function expandV6(ip) {
  const [head, tail = ''] = ip.toLowerCase().split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const fill = ip.includes('::') ? Array(8 - h.length - t.length).fill('0') : [];
  return [...h, ...fill, ...t].map((g) => g.padStart(4, '0')).join('');
}

// Nome DNS da consulta de origem (ASN) da Team Cymru.
function originName(ip) {
  if (net.isIP(ip) === 4) return `${ip.split('.').reverse().join('.')}.origin.asn.cymru.com`;
  return `${expandV6(ip).split('').reverse().join('.')}.origin6.asn.cymru.com`;
}

const txt = (rows) => (rows || []).map((r) => (Array.isArray(r) ? r.join('') : String(r)));
const fields = (s) => String(s).split('|').map((x) => x.trim());

function countryName(code) {
  if (!code) return null;
  if (code === 'EU') return 'Europa (registro regional)';
  try { return new Intl.DisplayNames(['pt-BR'], { type: 'region' }).of(code) || code; } catch { return code; }
}

async function lookupFresh(ip, resolver) {
  const out = { ip, versao: net.isIP(ip), publico: true, asn: [], prefixo: null, paisCodigo: null, pais: null, registro: null, alocado: null, rdns: [], indisponivel: false };
  const [orig, rev] = await Promise.all([attempt(() => resolver.resolveTxt(originName(ip))), attempt(() => resolver.reverse(ip))]);
  if (rev.s === 'ok') out.rdns = rev.data.slice(0, 3);
  if (orig.s === 'ok') {
    const line = txt(orig.data)[0];
    if (line) {
      const [asns, prefix, cc, reg, date] = fields(line);
      out.prefixo = prefix || null;
      out.paisCodigo = /^[A-Z]{2}$/.test(cc || '') ? cc : null;
      out.pais = countryName(out.paisCodigo);
      out.registro = reg || null;
      out.alocado = /^\d{4}-\d{2}-\d{2}$/.test(date || '') ? date : null;
      const list = (asns || '').split(/\s+/).filter((a) => /^\d{1,10}$/.test(a)).slice(0, 3);
      out.asn = await Promise.all(list.map(async (a) => {
        const nm = await attempt(() => resolver.resolveTxt(`AS${a}.asn.cymru.com`));
        const l = nm.s === 'ok' ? txt(nm.data)[0] : null;
        return { asn: Number(a), nome: l ? fields(l).slice(4).join(' | ') || null : null };
      }));
    }
  } else if (orig.s === 'err') out.indisponivel = true;
  return out;
}

async function lookupIp(ip, { resolver = defaultResolver(), useCache = true } = {}) {
  if (isBlockedIP(ip)) return { ip, versao: net.isIP(ip), publico: false, motivo: 'Endereço privado, reservado ou local: não pertence à internet pública, por isso não há o que consultar.' };
  const hit = cache.get(ip);
  if (useCache && hit && Date.now() - hit.t < CACHE_TTL_MS) return hit.v;
  const v = await withTimeout(lookupFresh(ip, resolver), LOOKUP_TIMEOUT_MS);
  if (!v.indisponivel) {
    if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value);
    cache.set(ip, { t: Date.now(), v });
  }
  return v;
}

const HOST_RE = /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$/i;

// Aceita um IP, um domínio ou uma URL. Devolve { consulta, tipo, host, ips }. Erros de entrada viram Error com mensagem em português.
async function resolveQuery(q, { resolver = defaultResolver() } = {}) {
  const raw = String(q || '').trim();
  if (!raw || raw.length > 300) throw new Error('Informe um endereço IP ou um domínio (até 300 caracteres).');
  const direct = cleanIp(raw);
  if (direct) return { consulta: raw, tipo: 'ip', host: null, ips: [direct] };
  let host = raw;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) { try { host = new URL(raw).hostname; } catch { throw new Error('Endereço inválido.'); } }
  host = host.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  const asIp = cleanIp(host);
  if (asIp) return { consulta: raw, tipo: 'ip', host: null, ips: [asIp] };
  if (!HOST_RE.test(host)) throw new Error('Informe um endereço IP válido (IPv4 ou IPv6) ou um nome de domínio.');
  const [a, aaaa] = await Promise.all([attempt(() => resolver.resolve4(host)), attempt(() => resolver.resolve6(host))]);
  const ips = [...new Set([...a.data, ...aaaa.data])].slice(0, MAX_RESULTS);
  if (!ips.length) throw new Error('Esse domínio não tem endereço IP (registro A ou AAAA) ou não existe.');
  return { consulta: raw, tipo: 'dominio', host, ips };
}

// Resposta da API: sem q => só o IP do visitante (nenhum serviço de terceiros é consultado); com q => consulta completa.
async function ipApi({ q, clientIp, resolver } = {}) {
  if (q === undefined || q === null || q === '') {
    const ip = cleanIp(clientIp);
    if (!ip) return { status: 200, body: { ip: null, aviso: 'Não foi possível identificar o seu endereço IP.' } };
    return { status: 200, body: { ip, versao: net.isIP(ip), publico: !isBlockedIP(ip) } };
  }
  let r;
  try { r = await resolveQuery(q, { resolver }); } catch (e) { return { status: 400, body: { error: e.message } }; }
  const resultados = await Promise.all(r.ips.map((ip) => lookupIp(ip, { resolver }).catch(() => ({ ip, versao: net.isIP(ip), publico: true, asn: [], rdns: [], indisponivel: true }))));
  return {
    status: 200,
    body: {
      consulta: r.consulta, tipo: r.tipo, host: r.host, resultados,
      aviso: 'O país é o do registro do bloco de IPs na entidade que o distribui, e não a localização física do equipamento. Em CDNs, VPNs e redes de operadoras, o IP pode estar muito longe do usuário ou do servidor.',
    },
  };
}

// ---- Relatório: "onde o site está hospedado" (item informativo na seção DNS) ----
const label = (r) => `${r.ip} — ${r.asn.length ? r.asn.map((a) => `AS${a.asn}${a.nome ? ` ${a.nome}` : ''}`).join(' / ') : 'provedor não identificado'}${r.pais ? ` (${r.pais})` : ''}`;

async function addHosting(section, host, { resolver = defaultResolver() } = {}) {
  try {
    const [a, aaaa] = await Promise.all([attempt(() => resolver.resolve4(host)), attempt(() => resolver.resolve6(host))]);
    const ips = [...new Set([...a.data, ...aaaa.data])].filter((ip) => !isBlockedIP(ip)).slice(0, 4);
    if (!ips.length) return section;
    const res = (await Promise.all(ips.map((ip) => lookupIp(ip, { resolver }).catch(() => null)))).filter((r) => r && r.publico);
    const known = res.filter((r) => r.asn.length);
    if (!known.length) return section;
    const codes = [...new Set(known.map((r) => r.paisCodigo).filter(Boolean))];
    const abroad = codes.filter((c) => c !== 'BR');
    let msg = `${known.length === 1 ? 'O endereço do site pertence' : 'Os endereços do site pertencem'} a ${[...new Set(known.flatMap((r) => r.asn.map((x) => x.nome || `AS${x.asn}`)))].slice(0, 3).join(', ')}.`;
    if (!codes.length) msg += ' País de registro não informado.';
    else if (!abroad.length) msg += ' Blocos registrados no Brasil.';
    else msg += ` Blocos registrados em: ${codes.map(countryName).join(', ')}. Se o site trata dados pessoais, vale checar com o jurídico a regra de transferência internacional de dados da LGPD. Em sites atrás de CDN, o IP mostrado é o da CDN, e não o do servidor de origem.`;
    section.checks.push(mk('hosting', 'Onde o site está hospedado', 0, 0, 'info', msg, null, res.map(label).join('\n')));
    (section.details = section.details || []).push({ label: 'Hospedagem e provedor por IP (país de registro do bloco)', lines: res.map((r) => `${label(r)}${r.prefixo ? ` · bloco ${r.prefixo}` : ''}${r.rdns.length ? ` · rDNS ${r.rdns[0]}` : ''}`) });
  } catch { /* informação extra: se falhar, o relatório segue sem ela */ }
  return section;
}

module.exports = { ipApi, lookupIp, resolveQuery, addHosting, cleanIp, originName, expandV6, countryName };

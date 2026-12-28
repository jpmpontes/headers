'use strict';
// Analisador de cabeçalho de e-mail. Roda NO NAVEGADOR (e no Node, para os testes): o texto colado nunca é enviado ao servidor.
// Só o IP que entregou a mensagem e os domínios do remetente (dados públicos) vão às APIs, e só se a pessoa permitir.
// O resultado é uma lista de SINAIS DE RISCO, não um veredito: falsos positivos e falsos negativos existem.
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api; else root.EmailHdr = api;
})(typeof self !== 'undefined' ? self : this, function () {
  const MAX_CHARS = 200000;
  const MAX_HEADERS = 500;
  const MAX_VALUE = 4000; // cada valor de cabeçalho é cortado aqui (evita regex lenta em entradas maliciosas)

  // ---------- utilidades ----------
  const SECOND_LEVEL = new Set(['com.br', 'net.br', 'org.br', 'gov.br', 'edu.br', 'mil.br', 'art.br', 'blog.br', 'eco.br', 'emp.br', 'eng.br', 'esp.br', 'far.br', 'fm.br', 'imb.br', 'ind.br', 'inf.br', 'jus.br', 'leg.br', 'mus.br', 'psc.br', 'radio.br', 'srv.br', 'tec.br', 'tv.br', 'vet.br', 'adv.br', 'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'co.za', 'com.ar', 'com.mx', 'com.co', 'com.pe', 'com.uy', 'com.py', 'com.bo', 'com.ve', 'co.in', 'com.cn', 'com.tr', 'com.pt']);
  function registrable(host) {
    const h = String(host || '').toLowerCase().replace(/\.$/, '');
    const l = h.split('.');
    if (l.length <= 2) return h;
    return SECOND_LEVEL.has(l.slice(-2).join('.')) ? l.slice(-3).join('.') : l.slice(-2).join('.');
  }
  const norm = (s) => String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  const same = (a, b) => !!a && !!b && registrable(a) === registrable(b);

  function lev(a, b) {
    const m = a.length, n = b.length;
    let prev = Array.from({ length: n + 1 }, (_, j) => j);
    for (let i = 1; i <= m; i++) {
      const cur = [i];
      for (let j = 1; j <= n; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = cur;
    }
    return prev[n];
  }

  // ---------- IPs ----------
  const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  function isV4(s) { const m = V4.exec(s); return !!m && m.slice(1).every((x) => Number(x) <= 255); }
  function isV6(s) {
    if (!/^[0-9a-f:.]+$/i.test(s) || (s.match(/:/g) || []).length < 2 || /:::/.test(s) || (s.match(/::/g) || []).length > 1) return false;
    const tail = s.split(':').pop();
    if (tail.includes('.') && !isV4(tail)) return false;
    return s.split(':').every((g) => g.length <= 4 || g.includes('.'));
  }
  function isPublicIp(ip) {
    if (isV4(ip)) {
      const [a, b, c] = ip.split('.').map(Number);
      return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) || (a === 192 && b === 0 && c <= 2) || (a === 198 && (b === 18 || b === 19)) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113));
    }
    if (isV6(ip)) {
      const x = ip.toLowerCase();
      const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(x);
      if (mapped) return isPublicIp(mapped[1]);
      return !(x === '::' || x === '::1' || /^f[cd]/.test(x) || /^fe[89ab]/.test(x) || /^ff/.test(x) || /^2001:0?db8:/.test(x));
    }
    return false;
  }
  const cleanIpToken = (t) => String(t || '').replace(/^ipv6:/i, '').replace(/^\[|\]$/g, '').trim();
  const asIp = (t) => { const c = cleanIpToken(t); return isV4(c) || isV6(c) ? c : ''; };

  // ---------- cabeçalhos ----------
  function decodeWords(s) {
    return String(s || '').replace(/=\?([\w-]+)\?([bq])\?([^?]*)\?=/gi, (_, cs, enc, txt) => {
      try {
        let bytes;
        if (enc.toLowerCase() === 'b') bytes = Uint8Array.from(atob(txt), (c) => c.charCodeAt(0));
        else bytes = Uint8Array.from(txt.replace(/_/g, ' ').replace(/=([0-9a-f]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16))), (c) => c.charCodeAt(0));
        return new TextDecoder(/^(utf-?8|iso-8859-1|us-ascii|windows-1252)$/i.test(cs) ? cs : 'utf-8').decode(bytes);
      } catch { return txt; }
    }).replace(/(\S)\s+(?=\S)/g, '$1 ').trim();
  }

  // Lê só o bloco de cabeçalhos (até a primeira linha em branco). O corpo, se vier junto, é descartado sem ser lido.
  function parseHeaders(text) {
    const raw = String(text || '').replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
    const headers = [];
    let cur = null;
    for (const line of raw.slice(0, MAX_CHARS).split('\n')) {
      if (line.trim() === '') { if (headers.length) break; continue; }
      if (/^[ \t]/.test(line) && cur) { if (cur.v.length < MAX_VALUE) cur.v = `${cur.v} ${line.trim()}`.slice(0, MAX_VALUE); continue; }
      const m = /^([!-9;-~]+):[ \t]*(.*)$/.exec(line);
      if (m) { cur = { n: m[1].toLowerCase(), nome: m[1], v: m[2].trim().slice(0, MAX_VALUE) }; headers.push(cur); if (headers.length >= MAX_HEADERS) break; } else cur = null;
    }
    const all = (n) => headers.filter((h) => h.n === n.toLowerCase()).map((h) => h.v);
    return { headers, all, get: (n) => all(n)[0] || '' };
  }

  function parseAddr(value) {
    const v = String(value || '').slice(0, 1000).replace(/\([^)]*\)/g, ' ').trim();
    if (!v) return null;
    let nome = '', email = '';
    const ang = /<([^<>]*)>/.exec(v);
    if (ang) { email = ang[1].trim(); nome = v.slice(0, ang.index).trim().replace(/^"|"$/g, '').replace(/\\"/g, '"'); } else {
      const bare = /[^\s<>"',;]+@[^\s<>"',;]+/.exec(v);
      if (bare) email = bare[0];
    }
    email = email.replace(/^mailto:/i, '').toLowerCase().replace(/[.,;]+$/, '');
    const at = email.lastIndexOf('@');
    const dominio = at > 0 ? email.slice(at + 1) : '';
    if (!dominio && !nome) return null;
    return { nome: decodeWords(nome), email, dominio };
  }

  // ---------- Authentication-Results / Received-SPF ----------
  function parseAuthResults(value) {
    const semi = String(value || '').replace(/\([^)]*\)/g, ' ').split(';').map((s) => s.trim()).filter(Boolean);
    let authserv = '';
    if (semi.length && !/^[a-z0-9-]+\s*=/i.test(semi[0])) authserv = semi.shift().split(/\s+/)[0];
    const out = { authserv, spf: null, dkim: [], dmarc: null, compauth: null, clientIp: '' };
    for (const part of semi) {
      const m = /^([a-z0-9-]+)\s*=\s*([a-z0-9-]+)(.*)$/i.exec(part);
      if (!m) continue;
      const metodo = m[1].toLowerCase(), res = m[2].toLowerCase();
      const props = {};
      for (const p of m[3].matchAll(/([a-z0-9-]+\.[a-z0-9._-]+)\s*=\s*"?([^\s";]+)"?/gi)) props[p[1].toLowerCase()] = p[2];
      const reason = /reason=(\d+)/i.exec(m[3]);
      if (metodo === 'spf' && !out.spf) out.spf = { res, mailfrom: props['smtp.mailfrom'] || props['smtp.helo'] || '', ip: asIp(props['smtp.client-ip']) };
      else if (metodo === 'dkim') out.dkim.push({ res, d: String(props['header.d'] || (props['header.i'] || '').replace(/^.*@/, '')).toLowerCase(), s: props['header.s'] || '' });
      else if (metodo === 'dmarc' && !out.dmarc) out.dmarc = { res, from: String(props['header.from'] || '').toLowerCase(), politica: (/\bp=(\w+)/i.exec(value || '') || [])[1] || '' };
      else if (metodo === 'compauth' && !out.compauth) out.compauth = { res, reason: reason ? reason[1] : '' };
      if (props['smtp.client-ip'] && !out.clientIp) out.clientIp = asIp(props['smtp.client-ip']);
    }
    return out;
  }

  function parseReceivedSpf(value) {
    const res = (/^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i.exec(value || '') || [])[1];
    if (!res) return null;
    const ip = asIp((/client-ip=([^;\s]+)/i.exec(value) || [])[1]);
    const mf = (/envelope-from=("?)([^;\s"]+)\1/i.exec(value) || [])[2] || '';
    return { res: res.toLowerCase(), ip, mailfrom: mf };
  }

  // ---------- Received ----------
  function parseReceived(value) {
    const semi = value.lastIndexOf(';');
    const quando = semi >= 0 ? new Date(value.slice(semi + 1).trim()) : null;
    const body = semi >= 0 ? value.slice(0, semi) : value;
    const fm = /^from\s+(.*?)(?:\s+by\s+|$)/i.exec(body);
    const bm = /\sby\s+(\S+)/i.exec(body);
    const ips = [];
    if (fm) {
      for (const t of fm[1].matchAll(/[[(]\s*([^\]\s)]+)\s*[\])]/g)) { const ip = asIp(t[1]); if (ip && !ips.includes(ip)) ips.push(ip); }
      if (!ips.length) { const bare = /(?:^|\s)((?:\d{1,3}\.){3}\d{1,3})(?:\s|$)/.exec(fm[1]); if (bare && asIp(bare[1])) ips.push(bare[1]); }
    }
    return { de: fm ? fm[1].split(/\s+/)[0] : '', por: bm ? bm[1] : '', ips, publicos: ips.filter(isPublicIp), quando: quando && !Number.isNaN(quando.getTime()) ? quando : null };
  }

  // ---------- extração ----------
  function extract(text) {
    if (String(text || '').length > MAX_CHARS) return { erro: 'O texto é grande demais. Cole apenas o cabeçalho do e-mail (as linhas antes da primeira linha em branco).' };
    const p = parseHeaders(text);
    const nomes = new Set(p.headers.map((h) => h.n));
    if (p.headers.length < 3 || !(nomes.has('from') || nomes.has('received') || nomes.has('return-path'))) {
      return { erro: 'Não encontramos um cabeçalho de e-mail nesse texto. Copie o cabeçalho completo (em geral, "Mostrar original" ou "Exibir origem da mensagem") e cole aqui.' };
    }
    const from = parseAddr(p.get('from'));
    if (!from || !from.dominio) return { erro: 'O cabeçalho não tem um remetente (From) legível. Confira se copiou o cabeçalho inteiro.' };
    const rp = parseAddr(p.get('return-path'));
    const rt = parseAddr(p.get('reply-to'));
    const mid = /@([^>\s]+)/.exec(p.get('message-id'));
    const data = p.get('date') ? new Date(p.get('date')) : null;

    const arAll = p.all('authentication-results');
    const ar = arAll.length ? parseAuthResults(arAll[0]) : null;
    const rspf = p.all('received-spf').length ? parseReceivedSpf(p.all('received-spf')[0]) : null;
    const auth = {
      fonte: ar ? 'Authentication-Results' : (rspf ? 'Received-SPF' : null),
      authserv: ar ? ar.authserv : '',
      spf: (ar && ar.spf) || (rspf ? { res: rspf.res, mailfrom: rspf.mailfrom, ip: rspf.ip } : null),
      dkim: ar ? ar.dkim : [], dmarc: ar ? ar.dmarc : null, compauth: ar ? ar.compauth : null,
      varios: arAll.length,
    };

    const saltos = p.all('received').map(parseReceived); // do mais recente (topo) para o mais antigo
    const clienteSpf = (ar && (ar.clientIp || (ar.spf && ar.spf.ip))) || (rspf && rspf.ip) || '';
    let entrega = null;
    if (clienteSpf && isPublicIp(clienteSpf)) entrega = { ip: clienteSpf, fonte: 'registrado pelo seu provedor na checagem de SPF' };
    else {
      const h = saltos.find((s) => s.publicos.length);
      if (h) entrega = { ip: h.publicos[0], fonte: 'primeiro servidor externo que aparece no topo dos Received' };
    }

    const sig = p.all('dkim-signature').map((v) => ({ d: (/\bd=([^;\s]+)/i.exec(v) || [])[1] || '', s: (/\bs=([^;\s]+)/i.exec(v) || [])[1] || '' })).filter((x) => x.d);

    const spam = { flag: null, status: '', score: null, scl: null, cat: [], sfv: '' };
    const xsf = p.get('x-spam-flag');
    if (xsf) spam.flag = /^yes/i.test(xsf);
    const xss = p.get('x-spam-status');
    if (xss) { spam.status = xss.slice(0, 120); if (spam.flag === null) spam.flag = /^yes/i.test(xss); const sc = /score=(-?\d+(?:\.\d+)?)/i.exec(xss); if (sc) spam.score = Number(sc[1]); }
    if (spam.score === null && p.get('x-spam-score')) { const n = Number(p.get('x-spam-score')); if (Number.isFinite(n)) spam.score = n; }
    const forefront = p.get('x-forefront-antispam-report');
    const fr = {};
    for (const kv of forefront.split(';')) { const i = kv.indexOf(':'); if (i > 0) fr[kv.slice(0, i).trim().toUpperCase()] = kv.slice(i + 1).trim(); }
    const scl = p.get('x-ms-exchange-organization-scl') || fr.SCL;
    if (scl !== undefined && scl !== '' && Number.isFinite(Number(scl))) spam.scl = Number(scl);
    spam.sfv = (fr.SFV || '').toUpperCase();
    spam.cat = (fr.CAT || '').toUpperCase().split(/[,\s]+/).filter(Boolean);

    return {
      cabecalhos: p.headers.length, from, returnPath: rp, replyTo: rt, sender: parseAddr(p.get('sender')),
      messageIdDominio: mid ? mid[1].toLowerCase() : '', temMessageId: !!p.get('message-id'),
      data: data && !Number.isNaN(data.getTime()) ? data : null,
      auth, assinaturas: sig, saltos, entrega, spam,
      lista: { descadastro: !!p.get('list-unsubscribe'), precedence: p.get('precedence').toLowerCase() },
    };
  }

  // ---------- marcas e domínios parecidos ----------
  const MARCAS = [
    { nome: 'Itaú', t: ['itau'], d: ['itau.com.br', 'itau-unibanco.com.br', 'itaucard.com.br', 'itau.com'] },
    { nome: 'Bradesco', t: ['bradesco'], d: ['bradesco.com.br', 'bradescoseguros.com.br', 'bradescard.com.br', 'bradesco.com'] },
    { nome: 'Santander', t: ['santander'], d: ['santander.com.br', 'santander.com', 'santander.es'] },
    { nome: 'Banco do Brasil', t: ['bancodobrasil'], nomes: ['banco do brasil'], d: ['bb.com.br', 'bancodobrasil.com.br'] },
    { nome: 'Caixa Econômica Federal', t: [], nomes: ['caixa economica', 'caixa federal'], d: ['caixa.gov.br', 'caixa.com.br'] },
    { nome: 'Nubank', t: ['nubank'], d: ['nubank.com.br', 'nu.com.br', 'nubank.com'] },
    { nome: 'Banco Inter', t: ['bancointer'], nomes: ['banco inter'], d: ['bancointer.com.br', 'inter.co'] },
    { nome: 'Sicredi', t: ['sicredi'], d: ['sicredi.com.br'] },
    { nome: 'Sicoob', t: ['sicoob'], d: ['sicoob.com.br'] },
    { nome: 'PicPay', t: ['picpay'], d: ['picpay.com'] },
    { nome: 'Mercado Livre / Mercado Pago', t: ['mercadolivre', 'mercadolibre', 'mercadopago'], nomes: ['mercado livre', 'mercado pago'], d: ['mercadolivre.com.br', 'mercadolivre.com', 'mercadolibre.com', 'mercadopago.com.br', 'mercadopago.com'] },
    { nome: 'PayPal', t: ['paypal'], d: ['paypal.com', 'paypal.com.br'] },
    { nome: 'Microsoft', t: ['microsoft'], d: ['microsoft.com', 'microsoftonline.com', 'office.com', 'office365.com', 'outlook.com', 'live.com', 'msn.com', 'windows.com', 'azure.com', 'sharepoint.com'] },
    { nome: 'Apple', t: ['apple', 'icloud'], d: ['apple.com', 'apple.com.br', 'icloud.com', 'itunes.com'] },
    { nome: 'Google', t: ['google'], d: ['google.com', 'google.com.br', 'gmail.com', 'googlemail.com', 'youtube.com', 'googlegroups.com'] },
    { nome: 'Amazon', t: ['amazon'], d: ['amazon.com', 'amazon.com.br', 'amazonses.com', 'amazonaws.com'] },
    { nome: 'Netflix', t: ['netflix'], d: ['netflix.com'] },
    { nome: 'Correios', t: ['correios'], d: ['correios.com.br'] },
    { nome: 'Receita Federal', t: [], nomes: ['receita federal'], d: ['gov.br'] },
    { nome: 'Serasa', t: ['serasa'], d: ['serasa.com.br', 'serasaexperian.com.br', 'serasaconsumidor.com.br'] },
    { nome: 'Meta (Facebook, Instagram, WhatsApp)', t: ['facebook', 'instagram', 'whatsapp'], d: ['facebook.com', 'facebookmail.com', 'instagram.com', 'whatsapp.com', 'meta.com', 'fb.com'] },
    { nome: 'LinkedIn', t: ['linkedin'], d: ['linkedin.com'] },
    { nome: 'FedEx', t: ['fedex'], d: ['fedex.com'] },
    { nome: 'Shopee', t: ['shopee'], d: ['shopee.com.br', 'shopee.com'] },
    { nome: 'Magazine Luiza', t: ['magalu', 'magazineluiza'], d: ['magazineluiza.com.br', 'magalu.com.br', 'magalu.com'] },
    { nome: 'Americanas', t: ['americanas'], d: ['americanas.com.br', 'americanas.com'] },
  ];
  const legit = (host, marca) => marca.d.some((d) => host === d || host.endsWith(`.${d}`));
  const leet = (s) => s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/[01345$7]/g, (c) => ({ 0: 'o', 1: 'l', 3: 'e', 4: 'a', 5: 's', $: 's', 7: 't' }[c]));
  const WEBMAIL = new Set(['gmail.com', 'outlook.com', 'hotmail.com', 'live.com', 'yahoo.com', 'yahoo.com.br', 'icloud.com', 'proton.me', 'protonmail.com', 'bol.com.br', 'uol.com.br', 'terra.com.br', 'aol.com', 'gmx.com', 'mail.com', 'zoho.com', 'yandex.com', 'mail.ru']);
  const TLDS_RUINS = new Set(['zip', 'mov', 'top', 'xyz', 'click', 'icu', 'cfd', 'sbs', 'rest', 'quest', 'cyou', 'monster', 'buzz', 'cam', 'lol']);

  // Compara o domínio do remetente com marcas conhecidas.
  function analisarMarca(host, nomeExibido) {
    const reg = registrable(host);
    const labels = host.split('.');
    const tld = labels[labels.length - 1];
    const sinais = [];
    const nome = norm(nomeExibido);
    for (const m of MARCAS) {
      if (legit(host, m)) continue;
      // 1) o nome da marca em algum rótulo do domínio
      const regLabel = reg.split('.')[0];
      const segs = labels.slice(0, -1).flatMap((l) => l.split('-'));
      const regSegs = regLabel.split('-');
      let achou = null;
      for (const t of m.t) {
        const typo = regSegs.some((s) => s !== t && (leet(s) === t || (s.length >= 6 && t.length >= 6 && lev(s, t) <= 1)));
        if (typo) { achou = { tipo: 'parecido', t }; break; }
        if (regSegs.includes(t)) achou = { tipo: 'nome-no-dominio', t };
        else if (!achou && segs.includes(t)) achou = { tipo: 'nome-no-subdominio', t };
      }
      if (achou) { sinais.push({ marca: m.nome, ...achou }); continue; }
      // 2) o nome exibido cita a marca, mas o domínio não é dela
      const cita = [...m.t, ...(m.nomes || [])].some((n) => new RegExp(`(^|[^a-z0-9])${n}([^a-z0-9]|$)`).test(nome));
      if (cita) sinais.push({ marca: m.nome, tipo: 'nome-exibido' });
    }
    return { sinais, tldRuim: TLDS_RUINS.has(tld), idn: labels.some((l) => l.startsWith('xn--')) };
  }

  // ---------- avaliação ----------
  const DUAS_DIAS = 2 * 86400000;
  function nivelDe(pts) { return pts >= 3 ? 'alto' : pts >= 1 ? 'atencao' : 'ok'; }

  const DICA = {
    alto: 'Não clique em links, não abra anexos e não responda. Confirme com o remetente por outro canal (telefone ou o site oficial digitado por você) e avise o time de TI ou o provedor de e-mail.',
    atencao: 'Desconfie e confirme antes de agir: não clique em links nem abra anexos até ter certeza de quem enviou.',
    ok: 'Não encontramos sinais fortes de problema neste cabeçalho. Isso não garante que o e-mail seja legítimo: golpes bem feitos podem passar nesta análise. Em caso de pedido urgente, de dinheiro ou de senha, confirme por outro canal.',
  };

  // net = { ip: corpo de /api/ip?q=<ip> | null, dominios: { dom: item de /api/maildom } | null, offline: bool, falhaIp, falhaDominios }
  function evaluate(f, net = {}) {
    const S = [];
    const add = (id, pts, titulo, texto, gloss) => S.push({ id, pts, nivel: pts >= 3 ? 'alto' : pts >= 1 ? 'atencao' : 'ok', titulo, texto, gloss: gloss || null });
    const info = (id, titulo, texto, gloss) => S.push({ id, pts: 0, nivel: 'info', titulo, texto, gloss: gloss || null });
    const fromHost = f.from.dominio;
    const fromReg = registrable(fromHost);
    const a = f.auth;

    // 1) marcações do próprio provedor
    const sp = f.spam;
    if (sp.flag === true) add('spamflag', 3, 'O provedor marcou como spam', `O cabeçalho traz a marcação de spam do servidor que recebeu a mensagem${sp.score !== null ? ` (pontuação ${sp.score})` : ''}.`);
    else if (sp.scl !== null && sp.scl >= 5) add('scl', 3, 'Nível de spam alto no Microsoft 365', `O servidor atribuiu SCL ${sp.scl} (valores de 5 a 9 indicam spam).`);
    else if (sp.sfv === 'SPM' || sp.cat.some((c) => /^(PHSH|HPHSH|SPM|HSPM|MALW)$/.test(c))) add('forefront', 3, 'O Microsoft 365 classificou como spam ou phishing', `Classificação do servidor: ${[sp.sfv && `SFV:${sp.sfv}`, ...sp.cat.map((c) => `CAT:${c}`)].filter(Boolean).join(', ')}.`);
    else if (sp.flag === false || (sp.scl !== null && sp.scl <= 1) || sp.sfv === 'NSPM') add('spamok', 0, 'O provedor não marcou como spam', 'A marcação do servidor que recebeu a mensagem não aponta spam. O filtro dele pode errar.');

    // 2) autenticação registrada pelo provedor de quem recebeu
    const dkimPass = a.dkim.filter((d) => d.res === 'pass');
    const alinhaDkim = dkimPass.some((d) => same(d.d, fromHost));
    const mfHost = (a.spf && a.spf.mailfrom ? a.spf.mailfrom.replace(/^.*@/, '') : '') || (f.returnPath ? f.returnPath.dominio : '');
    const alinhaSpf = !!a.spf && a.spf.res === 'pass' && same(mfHost, fromHost);
    const dmarcRes = a.dmarc ? a.dmarc.res : null;
    const dmarcOk = dmarcRes === 'pass' || (!a.dmarc && (alinhaDkim || alinhaSpf));
    const temAuth = !!a.fonte;

    if (!temAuth) {
      info('semauth', 'Sem resultado de SPF, DKIM ou DMARC no cabeçalho', 'Não achamos Authentication-Results nem Received-SPF. Sem eles, não dá para saber se o remetente foi autenticado. Confira se copiou o cabeçalho completo; alguns provedores simples não registram esse resultado.', 'dmarc');
    } else {
      if (a.varios > 1) info('variosauth', 'Há mais de um resultado de autenticação', `Usamos só o mais recente (o do topo), registrado por ${a.authserv || 'o seu provedor'}. Os mais antigos podem ter sido escritos por quem enviou e não valem como prova.`);
      const s = a.spf ? a.spf.res : null;
      if (s === 'pass') add('spf', 0, 'SPF aprovado', 'O servidor que enviou está autorizado pelo domínio do envelope (Return-Path).', 'spf');
      else if (s === 'fail') add('spf', dmarcOk ? 1 : 3, 'SPF reprovado', 'O servidor que enviou NÃO está autorizado pelo domínio do envelope.' + (dmarcOk ? ' Como o DMARC passou, pode ser um encaminhamento legítimo.' : ''), 'spf');
      else if (s === 'softfail') add('spf', 1, 'SPF com falha branda (softfail)', 'O domínio indica que esse servidor provavelmente não deveria enviar por ele.', 'spf');
      else if (s === 'neutral' || s === 'none') add('spf', dmarcOk ? 0 : 1, s === 'none' ? 'Domínio sem SPF' : 'SPF neutro', 'O domínio do envelope não afirma se esse servidor é autorizado.', 'spf');
      else if (s) info('spf', 'SPF não conclusivo', `Resultado: ${s}. Costuma ser falha temporária de DNS ou erro de configuração do domínio.`, 'spf');

      if (dkimPass.length) add('dkim', 0, 'DKIM aprovado', `A assinatura digital do domínio ${dkimPass[0].d || '(não informado)'} foi verificada: o conteúdo não foi alterado depois de assinado.`, 'dkim');
      else if (a.dkim.length) add('dkim', dmarcOk ? 0 : 1, 'DKIM reprovado', 'Há assinatura, mas ela não confere: a mensagem pode ter sido alterada no caminho ou a assinatura é falsa.', 'dkim');
      else add('dkim', dmarcOk ? 0 : 1, 'Sem assinatura DKIM verificada', 'Nenhuma assinatura DKIM foi validada.', 'dkim');

      if (dmarcRes === 'pass') add('dmarc', 0, 'DMARC aprovado', `O remetente visível (${fromHost}) é do mesmo domínio que foi autenticado por SPF ou DKIM.`, 'dmarc');
      else if (dmarcRes === 'fail') add('dmarc', 3, 'DMARC reprovado', `O remetente visível (${fromHost}) não bate com o domínio autenticado. É o sinal clássico de falsificação${a.dmarc.politica && /^(reject|quarantine)$/i.test(a.dmarc.politica) ? ', e o domínio pede que esse e-mail seja barrado' : ''}.`, 'spoofing-de-email');
      else if (dmarcRes) info('dmarc', 'DMARC sem resultado conclusivo', `Resultado: ${dmarcRes}.`, 'dmarc');
      else if (dmarcOk) add('dmarc', 0, 'Remetente alinhado com a autenticação', 'SPF ou DKIM aprovados no mesmo domínio do remetente visível (o provedor não registrou o DMARC).', 'dmarc');
      else add('dmarc', 1, 'Nenhuma autenticação bate com o remetente visível', `Nem SPF nem DKIM aprovaram em nome de ${fromHost}. O domínio do remetente pode ter sido apenas imitado.`, 'spoofing-de-email');

      if (a.compauth && a.compauth.res === 'fail') add('compauth', 3, 'Autenticação composta reprovada (Microsoft 365)', `compauth=fail${a.compauth.reason ? `, motivo ${a.compauth.reason}` : ''}: o Microsoft 365 considera o remetente falsificado.`, 'spoofing-de-email');
    }

    // 3) quem aparece como remetente
    const marca = analisarMarca(fromHost, f.from.nome);
    const mostradoOutro = (f.from.nome.match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/ig) || []).map((x) => x.split('@')[1]).find((d) => !same(d, fromHost));
    if (mostradoOutro) add('nomeemail', 3, 'O nome exibido mostra outro endereço', `O "nome" do remetente contém um endereço de ${mostradoOutro}, mas o e-mail real é de ${fromHost}. É um truque para parecer outra pessoa.`, 'spoofing-de-email');
    for (const s of marca.sinais) {
      if (s.tipo === 'parecido') add('marca-' + s.marca, 3, `Domínio imita ${s.marca}`, `${fromHost} lembra o nome de ${s.marca} com letras trocadas (ou números no lugar de letras), mas não é um domínio dela. É uma técnica comum de phishing.`, 'dominios-parecidos');
      else if (s.tipo === 'nome-no-subdominio') add('marca-' + s.marca, 3, `Usa o nome de ${s.marca} só para enganar`, `O nome da marca aparece no começo do endereço (${fromHost}), mas o domínio real é ${fromReg}, que não pertence a ela.`, 'dominios-parecidos');
      else if (s.tipo === 'nome-no-dominio') add('marca-' + s.marca, 1, `O domínio cita ${s.marca}, mas não é o oficial`, `${fromReg} contém o nome de ${s.marca}, sem ser um domínio conhecido dela. Pode ser um parceiro legítimo (marketing, cobrança) ou uma imitação: confirme.`, 'dominios-parecidos');
      else add('marca-' + s.marca, 1, `O nome exibido cita ${s.marca}, mas o domínio não é dela`, `O remetente se apresenta como "${f.from.nome}", e o e-mail real é de ${fromHost}.`, 'dominios-parecidos');
    }
    if (marca.idn) add('idn', 1, 'Domínio com caracteres internacionais (punycode)', 'Domínios que começam com "xn--" podem usar letras de outros alfabetos parecidas com as nossas para imitar uma marca.', 'dominios-parecidos');
    if (marca.tldRuim) add('tld', 1, 'Terminação de domínio muito usada em campanhas de spam', `Terminações como .${fromHost.split('.').pop()} são baratas e frequentes em golpes, embora também tenham uso legítimo.`);

    if (f.replyTo && f.replyTo.dominio && !same(f.replyTo.dominio, fromHost)) {
      const wm = WEBMAIL.has(registrable(f.replyTo.dominio)) && !WEBMAIL.has(fromReg);
      add('replyto', wm ? 2 : 1, 'As respostas vão para outro endereço', `Se você responder, a mensagem vai para ${f.replyTo.email || f.replyTo.dominio}, que não é do domínio do remetente (${fromHost}).${wm ? ' Ainda por cima é um e-mail gratuito, comum em fraudes de "falso fornecedor" ou "falso executivo".' : ''}`, 'phishing');
    }
    if (f.returnPath && f.returnPath.dominio && !same(f.returnPath.dominio, fromHost) && !dmarcOk && temAuth) {
      add('returnpath', 1, 'Endereço de retorno diferente do remetente', `O Return-Path é de ${f.returnPath.dominio}, e o remetente visível é de ${fromHost}. Em envios legítimos por plataformas de e-mail isso é comum, mas aqui nada autenticou o remetente visível.`, 'spoofing-de-email');
    }

    // 4) cabeçalhos e datas
    if (!f.temMessageId) add('semmid', 1, 'Sem Message-ID', 'Programas e servidores de e-mail legítimos sempre criam esse identificador. Sua ausência é comum em envios forjados.');
    const entregaEm = f.saltos.find((s) => s.quando);
    if (f.data && entregaEm) {
      const d = f.data.getTime() - entregaEm.quando.getTime();
      if (d > 86400000) add('datafutura', 1, 'Data de envio no futuro', 'A data do cabeçalho (Date) é posterior ao momento em que a mensagem foi recebida. O relógio do remetente pode estar errado, ou a data foi forjada.');
      else if (-d > 7 * 86400000) add('dataantiga', 1, 'Data de envio muito anterior à entrega', 'A mensagem diz ter sido enviada há mais de uma semana antes de chegar. Filas de entrega raramente demoram tanto.');
    }
    let foraDeOrdem = 0, maxAtraso = 0;
    for (let i = 0; i < f.saltos.length - 1; i++) {
      const n = f.saltos[i].quando, o = f.saltos[i + 1].quando;
      if (!n || !o) continue;
      const delta = n.getTime() - o.getTime();
      if (delta < -5 * 60000) foraDeOrdem++;
      maxAtraso = Math.max(maxAtraso, delta);
    }
    if (foraDeOrdem) add('ordem', 1, 'Horários fora de ordem no trajeto', 'Alguns registros de passagem (Received) têm horário anterior ao do servidor anterior. Pode ser relógio desregulado ou linhas inseridas à mão.');
    else if (maxAtraso > DUAS_DIAS) info('atraso', 'Demora grande entre servidores', 'Um dos saltos levou mais de dois dias. Acontece com filas de reenvio, mas é incomum.');
    if (f.lista.descadastro) info('lista', 'Tem link de descadastro (List-Unsubscribe)', 'É típico de newsletters e envios em massa legítimos, mas golpistas também podem copiar esse cabeçalho. Não use como prova de que é seguro.');

    // 5) consultas externas (só se a pessoa permitiu)
    if (net.offline) {
      info('offline', 'Consultas externas desligadas', 'Você escolheu analisar só no navegador. Ficaram de fora a checagem do domínio do remetente (SPF, DMARC, existência) e a do provedor do IP de origem.');
    } else {
      const doms = net.dominios;
      if (doms) {
        const dF = doms[fromReg] || doms[fromHost];
        const dH = doms[fromHost];
        if (dF && dF.existe === false) add('dominioinexistente', 3, 'O domínio do remetente não existe', `${fromReg} não tem registro no DNS. Quem usa um endereço assim não pode receber respostas: é típico de remetente forjado.`, 'spoofing-de-email');
        else if (dF && dF.existe) {
          const dm = (dH && dH.dmarc && dH.dmarc.presente) ? dH.dmarc : (dF.dmarc || {});
          if (dm.presente) {
            if (dm.politica === 'reject' || dm.politica === 'quarantine') add('dmarcdom', 0, `O domínio ${fromReg} exige proteção DMARC (${dm.politica})`, 'Domínios com essa política são mais difíceis de falsificar.', 'dmarc');
            else info('dmarcdom', `DMARC de ${fromReg} só monitora (p=${dm.politica || 'none'})`, 'Nesse modo, e-mails falsificados não são barrados pelo domínio. O provedor de quem recebe pode ainda assim bloquear.', 'dmarc');
          } else add('dmarcdom', 1, `${fromReg} não publica DMARC`, 'Sem DMARC, o domínio é mais fácil de falsificar e não pede que e-mails reprovados sejam barrados.', 'dmarc');
          if (dF.spf && dF.spf.presente === false) add('spfdom', 1, `${fromReg} não publica SPF`, 'O domínio não informa quais servidores podem enviar em nome dele.', 'spf');
          else if (dF.spf && dF.spf.presente && dF.spf.politica === 'pass') add('spfdom', 1, `O SPF de ${fromReg} autoriza qualquer servidor (+all)`, 'Na prática, isso desliga a proteção do SPF.', 'spf');
          if (dF.mx && !dF.mx.presente && !dF.mx.semEmail && !dF.mx.temEndereco) add('mxdom', 1, `${fromReg} não recebe e-mail`, 'O domínio existe, mas não tem MX nem endereço de servidor: respostas não chegariam.', 'registro-mx');
        }
      } else if (net.falhaDominios) info('falhadominios', 'Não conseguimos consultar o domínio do remetente', 'A consulta de SPF, DMARC e existência do domínio falhou agora. Tente de novo mais tarde.');

      const r = net.ip && net.ip.resultados && net.ip.resultados[0];
      if (r && r.publico !== false) {
        const prov = (r.asn || []).map((x) => `AS${x.asn}${x.nome ? ` ${x.nome}` : ''}`).join(' / ') || 'não identificado';
        info('origem', `Servidor de origem: ${r.ip}`, `Provedor: ${prov}${r.pais ? ` · país de registro: ${r.pais}` : ''}${r.rdns && r.rdns.length ? ` · nome reverso: ${r.rdns[0]}` : ''}. O país é o do registro do bloco de IPs, não a posição física.`, 'asn-e-localizacao-de-ip');
        const rd = (r.rdns || [])[0] || '';
        if (!r.indisponivel) {
          if (!rd) add('rdns', 1, 'O servidor de origem não tem nome reverso (rDNS)', 'Servidores de e-mail bem administrados costumam ter um nome reverso configurado. A falta dele é comum em máquinas infectadas ou improvisadas.', 'asn-e-localizacao-de-ip');
          else if (/\b(dyn|dynamic|dsl|adsl|pool|dhcp|ppp|cable|broadband|cpe|resid|customer|cliente|dial|pppoe)\b/i.test(rd)) add('rdnsres', 2, 'Nome reverso típico de conexão residencial', `O nome reverso (${rd}) indica linha doméstica ou IP dinâmico. Servidores de empresas e provedores de e-mail raramente enviam dali; é comum em computadores infectados.`, 'asn-e-localizacao-de-ip');
          else if (/(\d{1,3}[-._]){3}\d{1,3}/.test(rd)) add('rdnsip', 1, 'Nome reverso com o próprio número do IP', `O nome reverso (${rd}) é gerado automaticamente a partir do IP, o que é típico de hospedagem genérica ou conexões sem identidade própria.`, 'asn-e-localizacao-de-ip');
        }
        if (r.paisCodigo && r.paisCodigo !== 'BR' && /\.br$/.test(fromHost)) info('paisorigem', 'Remetente .br, servidor registrado fora do Brasil', `O bloco de IPs está registrado em ${r.pais || r.paisCodigo}. É comum quando a empresa usa plataformas de e-mail internacionais, então isso é só um dado a conferir.`);
      } else if (net.falhaIp) info('falhaip', 'Não conseguimos consultar o IP de origem', 'A consulta do provedor do IP falhou agora. Tente de novo mais tarde.');
      else if (!f.entrega) info('semip', 'Não encontramos o IP de origem', 'Não há um IP público legível nos registros de passagem (Received). Isso acontece quando o cabeçalho foi copiado só em parte.');
    }

    const pontos = S.reduce((s, x) => s + x.pts, 0);
    const nivel = nivelDe(pontos);
    const ordem = { alto: 0, atencao: 1, info: 2, ok: 3 };
    S.sort((x, y) => ordem[x.nivel] - ordem[y.nivel] || y.pts - x.pts);
    const nAlto = S.filter((x) => x.nivel === 'alto').length, nAt = S.filter((x) => x.nivel === 'atencao').length;
    const titulo = nivel === 'alto' ? 'Alto risco' : nivel === 'atencao' ? 'Atenção' : 'Sem sinais fortes';
    const resumo = nivel === 'ok' ? 'Não encontramos sinais fortes de problema.' : `${nAlto ? `${nAlto} sinal${nAlto > 1 ? 'is' : ''} forte${nAlto > 1 ? 's' : ''}` : ''}${nAlto && nAt ? ' e ' : ''}${nAt ? `${nAt} ponto${nAt > 1 ? 's' : ''} de atenção` : ''}.`;
    return { nivel, titulo, resumo, dica: DICA[nivel], pontos, sinais: S };
  }

  const EXEMPLO = [
    'Delivered-To: voce@example.org',
    'Received: by 2002:a05:6a00:1234:b0:1:2:3 with SMTP id abc;',
    '        Tue, 15 Dec 2026 09:01:12 -0800 (PST)',
    'Received: from srv1.hospedagem-barata.example (srv1.hospedagem-barata.example. [9.9.9.9])',
    '        by mx.google.com with ESMTP id x1si123456pfd.100.2026.12.15.09.01.11',
    '        for <voce@example.org>; Tue, 15 Dec 2026 09:01:11 -0800 (PST)',
    'Authentication-Results: mx.google.com;',
    '       spf=fail (google.com: domain of seguranca@bradesc0-atendimento.example does not designate 9.9.9.9 as permitted sender) smtp.mailfrom=seguranca@bradesc0-atendimento.example;',
    '       dkim=none;',
    '       dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=bradesc0-atendimento.example',
    'Received-SPF: fail (google.com: domain of seguranca@bradesc0-atendimento.example does not designate 9.9.9.9 as permitted sender) client-ip=9.9.9.9;',
    'Return-Path: <seguranca@bradesc0-atendimento.example>',
    'From: "Bradesco Seguranca" <seguranca@bradesc0-atendimento.example>',
    'Reply-To: atendimento.bradesco.2026@gmail.com',
    'To: voce@example.org',
    'Subject: Sua conta sera bloqueada',
    'Date: Tue, 15 Dec 2026 09:01:05 -0800',
  ].join('\n');

  return { parseHeaders, parseAddr, parseAuthResults, parseReceivedSpf, parseReceived, extract, evaluate, analisarMarca, registrable, isPublicIp, EXEMPLO, MAX_CHARS };
});

'use strict';
// Analisar e-mail: o cabeçalho é lido aqui no navegador (emailhdr.js). Só o IP de origem e os domínios do remetente
// vão às APIs, e só se a pessoa não marcar "analisar só no navegador". Tudo é montado com nós DOM e textContent (CSP).
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const H = window.EmailHdr;

async function getJson(url) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 9000);
  try {
    const r = await fetch(url, { signal: ctl.signal });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || 'Erro na consulta');
    return d;
  } finally { clearTimeout(t); }
}

const ROTULO = { alto: 'Forte', atencao: 'Atenção', ok: 'OK', info: 'Info' };

function sinal(s) {
  const c = el('div', `sig ${s.nivel}`);
  const h = el('h3');
  h.append(el('span', `sig-tag ${s.nivel}`, ROTULO[s.nivel]), document.createTextNode(` ${s.titulo}`));
  c.append(h, el('p', null, s.texto));
  if (s.gloss) {
    const a = el('a', 'sig-link', 'Saiba mais no glossário');
    a.href = `/glossario/${s.gloss}.html`;
    c.append(a);
  }
  return c;
}

function linha(dl, k, v) { if (v) dl.append(el('dt', null, k), el('dd', null, v)); }
const addr = (a) => (a ? `${a.nome ? `${a.nome} ` : ''}<${a.email || a.dominio}>` : '');

function detalhes(f, net) {
  const dl = el('dl', 'det');
  linha(dl, 'Remetente (From)', addr(f.from));
  linha(dl, 'Return-Path', f.returnPath && f.returnPath.email);
  linha(dl, 'Reply-To', addr(f.replyTo));
  linha(dl, 'Resultados de autenticação', f.auth.fonte ? `${f.auth.fonte}${f.auth.authserv ? ` (${f.auth.authserv})` : ''}` : 'não encontrados');
  if (f.auth.spf) linha(dl, 'SPF', f.auth.spf.res);
  if (f.auth.dkim.length) linha(dl, 'DKIM', f.auth.dkim.map((d) => `${d.res}${d.d ? ` (${d.d})` : ''}`).join(', '));
  if (f.auth.dmarc) linha(dl, 'DMARC', f.auth.dmarc.res);
  linha(dl, 'Servidor que entregou', f.entrega ? `${f.entrega.ip} (${f.entrega.fonte})` : 'não identificado');
  linha(dl, 'Saltos (Received)', String(f.saltos.length));
  if (f.data) linha(dl, 'Data do envio', f.data.toLocaleString('pt-BR'));
  linha(dl, 'Linhas de cabeçalho lidas', String(f.cabecalhos));
  return dl;
}

function mostrar(f, r, net) {
  $('resultado').hidden = false;
  const v = $('veredito');
  v.replaceChildren();
  const box = el('div', `veredito ${r.nivel}`);
  box.append(el('div', 'veredito-t', r.titulo), el('p', 'veredito-r', r.resumo), el('p', null, r.dica));
  v.append(box);
  const s = $('sinais');
  s.replaceChildren(...r.sinais.map(sinal));
  $('detalhes').replaceChildren(detalhes(f, net));
  $('h-res').focus();
  $('resultado').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function analisar() {
  const est = $('estado'), go = $('go');
  est.className = ''; est.textContent = '';
  const f = H.extract($('hdr').value);
  if (f.erro) { est.className = 'error'; est.textContent = f.erro; return; }
  go.disabled = true;
  const net = { offline: $('offline').checked };
  if (!net.offline) {
    est.textContent = 'Consultando o domínio e o IP de origem…';
    const doms = [...new Set([H.registrable(f.from.dominio), f.from.dominio].filter(Boolean))].slice(0, 3);
    const [dom, ip] = await Promise.allSettled([
      getJson(`/api/maildom?d=${encodeURIComponent(doms.join(','))}`),
      f.entrega ? getJson(`/api/ip?q=${encodeURIComponent(f.entrega.ip)}`) : Promise.resolve(null),
    ]);
    if (dom.status === 'fulfilled') net.dominios = Object.fromEntries(dom.value.dominios.map((d) => [d.dominio, d]));
    else net.falhaDominios = true;
    if (ip.status === 'fulfilled') net.ip = ip.value;
    else net.falhaIp = true;
  }
  est.textContent = '';
  mostrar(f, H.evaluate(f, net), net);
  go.disabled = false;
}

$('go').addEventListener('click', analisar);
$('exemplo').addEventListener('click', () => { $('hdr').value = H.EXEMPLO; $('estado').textContent = 'Exemplo fictício carregado. Clique em Analisar.'; });
$('limpar').addEventListener('click', () => { $('hdr').value = ''; $('estado').textContent = ''; $('resultado').hidden = true; $('hdr').focus(); });
$('offline').addEventListener('change', (e) => {
  $('envio').textContent = e.target.checked
    ? 'Nada sairá do seu navegador. Ficam de fora as checagens do domínio do remetente e do provedor do IP de origem.'
    : 'Ao analisar, enviamos ao nosso servidor apenas dois dados públicos: o IP do servidor que entregou a mensagem (para descobrir o provedor e o país de registro) e o domínio do remetente (para ver SPF e DMARC). Marque a caixa acima para que nada saia do seu navegador.';
});

'use strict';
// Consulta de IP: tudo é montado com nós DOM e textContent, por causa da CSP do site.
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

async function api(q) {
  const r = await fetch('/api/ip' + (q ? '?q=' + encodeURIComponent(q) : ''));
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || 'Erro desconhecido');
  return d;
}

function row(dl, k, v) {
  if (v == null || v === '' || (Array.isArray(v) && !v.length)) return;
  dl.append(el('dt', null, k), el('dd', null, Array.isArray(v) ? v.join(', ') : String(v)));
}

function card(r) {
  const c = el('div', 'ipres' + (r.publico === false ? ' priv' : ''));
  const h = el('h3');
  h.append(el('span', 'ipaddr', r.ip), el('span', 'chip off', r.versao === 6 ? 'IPv6' : 'IPv4'));
  c.append(h);
  if (r.publico === false) { c.append(el('p', null, r.motivo)); return c; }
  if (r.indisponivel) { c.append(el('p', 'muted', 'O serviço de mapeamento não respondeu agora. Tente novamente em instantes.')); }
  const dl = el('dl');
  const asn = (r.asn || []).map((a) => `AS${a.asn}${a.nome ? ' · ' + a.nome : ''}`);
  row(dl, 'Provedor (ASN)', asn.length ? asn : (r.indisponivel ? null : 'Não identificado'));
  row(dl, 'País de registro', r.pais ? `${r.pais} (${r.paisCodigo})` : null);
  row(dl, 'Bloco de IPs', r.prefixo);
  row(dl, 'Registro regional', r.registro && r.registro.toUpperCase());
  row(dl, 'Alocado em', r.alocado && new Date(r.alocado + 'T12:00:00').toLocaleDateString('pt-BR'));
  row(dl, 'Nome reverso (rDNS)', r.rdns && r.rdns.length ? r.rdns : (r.indisponivel ? null : 'Sem nome reverso'));
  c.append(dl);
  return c;
}

function show(box, d) {
  box.replaceChildren();
  if (d.tipo === 'dominio') box.append(el('p', 'muted', `${d.host} aponta para ${d.resultados.length} endereço${d.resultados.length > 1 ? 's' : ''}:`));
  for (const r of d.resultados) box.append(card(r));
  if (d.aviso) box.append(el('p', 'hint', d.aviso));
}

let myIp = null;
(async () => {
  try {
    const d = await api();
    myIp = d.ip;
    $('meuip').textContent = d.ip || 'Não identificado';
    if (d.ip) {
      $('meuip-det').disabled = false; $('meuip-copy').disabled = false;
      if (d.publico === false) $('meuip-nota').textContent = 'Este endereço é privado ou local (comum em testes ou atrás de um proxy interno): não há o que consultar na internet pública.';
    }
  } catch (e) { $('meuip').textContent = 'Indisponível'; $('meuip-nota').textContent = e.message; }
})();

$('meuip-det').addEventListener('click', async (ev) => {
  const b = ev.currentTarget; b.disabled = true;
  try { show($('meuip-res'), await api(myIp)); } catch (e) { $('meuip-res').replaceChildren(el('p', 'error', e.message)); }
  b.disabled = false;
});
$('meuip-copy').addEventListener('click', async (ev) => {
  const b = ev.currentTarget;
  try { await navigator.clipboard.writeText(myIp); b.textContent = 'Copiado!'; } catch { b.textContent = 'Copie manualmente'; }
  setTimeout(() => { b.textContent = 'Copiar IP'; }, 1800);
});

$('ipform').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const st = $('ipstatus'), go = $('ipgo');
  st.className = ''; st.textContent = 'Consultando…'; go.disabled = true; $('ipres').replaceChildren();
  try { const d = await api($('ipq').value); st.textContent = ''; show($('ipres'), d); }
  catch (e) { st.className = 'error'; st.textContent = e.message; }
  go.disabled = false;
});

'use strict';
// Domínios parecidos: tudo é montado com nós DOM e textContent, por causa da CSP do site.
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

async function api(d) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 25000);
  try {
    const r = await fetch(`/api/lookalike?d=${encodeURIComponent(d)}`, { signal: ctl.signal });
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || 'Erro na consulta');
    return j;
  } catch (e) { throw new Error(e.name === 'AbortError' ? 'A consulta demorou demais. Tente novamente.' : e.message); } finally { clearTimeout(t); }
}

function item(r) {
  const c = el('div', `sig ${r.email ? 'atencao' : 'info'}`);
  const h = el('h3');
  h.append(el('span', 'ipaddr', r.dominio));
  if (r.email) h.append(el('span', 'sig-tag atencao', 'Recebe e-mail'));
  if (r.site) h.append(el('span', 'sig-tag info', 'Tem site'));
  c.append(h, el('p', null, `Variação: ${r.tipo}.`));
  return c;
}

function mostrar(d) {
  $('lres').hidden = false;
  const comEmail = d.registrados.filter((r) => r.email).length;
  const resumo = $('lresumo');
  resumo.replaceChildren();
  const box = el('div', `veredito ${d.totalRegistrados ? (comEmail ? 'atencao' : 'ok') : 'ok'}`);
  box.append(
    el('div', 'veredito-t', d.totalRegistrados ? `${d.totalRegistrados} variaç${d.totalRegistrados > 1 ? 'ões registradas' : 'ão registrada'}` : 'Nenhuma variação registrada'),
    el('p', 'veredito-r', `Verificamos ${d.verificadas} de ${d.geradas} variações de ${d.dominio}.${comEmail ? ` ${comEmail} ${comEmail > 1 ? 'recebem' : 'recebe'} e-mail.` : ''}`),
  );
  if (d.incompleto) box.append(el('p', null, 'A consulta atingiu o tempo máximo e parte das variações ficou sem verificar. Tente novamente para completar.'));
  if (d.indeterminadas) box.append(el('p', null, `${d.indeterminadas} variaç${d.indeterminadas > 1 ? 'ões' : 'ão'} não ${d.indeterminadas > 1 ? 'puderam' : 'pôde'} ser verificada${d.indeterminadas > 1 ? 's' : ''} agora (falha de DNS).`));
  resumo.append(box);
  $('llista').replaceChildren(...d.registrados.map(item));
  if (d.totalRegistrados > d.registrados.length) $('llista').append(el('p', 'hint', `Mostrando as ${d.registrados.length} primeiras de ${d.totalRegistrados}.`));
  $('laviso').textContent = d.aviso;
  $('h-res').focus();
  $('lres').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

$('lform').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const st = $('lstatus'), go = $('lgo');
  st.className = ''; st.textContent = 'Verificando as variações… pode levar até 15 segundos.'; go.disabled = true;
  try { const d = await api($('ldom').value.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '')); st.textContent = ''; mostrar(d); }
  catch (e) { st.className = 'error'; st.textContent = e.message; }
  go.disabled = false;
});

# Coreva Headers (MVP)

Analisador de headers de segurança HTTP. Node ≥ 20, sem dependências.

## Executar

```bash
npm start                 # http://localhost:3000
npm test                  # testes automatizados
```

Abra `http://localhost:3000`, digite um domínio e clique em **Analisar**.
API: `GET /api/scan?url=exemplo.com.br` (retorna JSON com nota, checks e headers).

## Variáveis de ambiente

| Variável | Padrão | Função |
|---|---|---|
| `PORT` | 3000 | Porta do servidor |
| `HOST` | 0.0.0.0 | Interface de escuta |
| `RATE_LIMIT` | 10 | Scans por minuto por IP |
| `TARGET_RATE_LIMIT` | 6 | Scans por minuto para o mesmo domínio-alvo |
| `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` | (off) | Ativam o captcha Cloudflare Turnstile |
| `CLIENT_IP_HEADER` | x-forwarded-for | Header com o IP real (use `cf-connecting-ip` atrás da Cloudflare) |
| `LOG_SALT` | aleatório | Sal para anonimizar IPs nos logs |
| `TRUST_PROXY` | (off) | `1` confia no header de IP do proxy (só atrás de proxy confiável) |
| `ALLOW_PRIVATE` | (off) | `1` desliga as travas SSRF. **Só para testes locais. Nunca em produção.** |

## Estrutura

```
server.js          servidor HTTP, rate limit, headers de segurança do próprio site
src/turnstile.js   verificação do captcha Cloudflare Turnstile
src/ssrf.js        validação de URL e bloqueio de IPs não públicos
src/fetcher.js     requisição com redirects revalidados e IP fixado
src/scanner.js     as verificações e o cálculo da nota
public/            frontend (HTML/CSS/JS sem inline, compatível com a CSP)
test/              testes (node:test)
docs/              viabilidade, custos e roadmap
Dockerfile, docker-compose.yml, Caddyfile, .env.example, DEPLOY.md   publicação em VPS
swa/, scripts/sync-swa.sh, DEPLOY-AZURE.md                            publicação no Azure Static Web Apps
```

## Testar um alvo local (modo dev)

```bash
ALLOW_PRIVATE=1 npm start
curl "localhost:3000/api/scan?url=http://127.0.0.1:8080"
```

## Limitações conhecidas do MVP

- Rate limit em memória (some ao reiniciar; não serve com várias instâncias).
- Sem histórico e sem checagem de TLS/DNS.
- Analisa só a página informada (não rastreia o site).
- Um certificado TLS inválido faz o scan falhar (mensagem de erro de conexão).

Publicação (alvo: `verifica.corevatech.com.br`):
- Azure Static Web Apps: [DEPLOY-AZURE.md](DEPLOY-AZURE.md) (pasta `swa/`)
- VPS com Docker e Caddy: [DEPLOY.md](DEPLOY.md)

Mais detalhes em [docs/viabilidade-e-custos.md](docs/viabilidade-e-custos.md).

## DNS: verificações avançadas
Saúde dos NS (consulta direta, serial do SOA), SOA/TTL, diversidade de rede dos NS, riscos de CNAME e DNSSEC
(via Cloudflare DoH; só o nome do domínio é enviado; `DNSSEC_DOH=0` desativa). Itens não testáveis ficam fora da nota.

## E-mail: verificações avançadas
STARTTLS e certificado dos MX (porta 25, sem enviar mensagens), política MTA-STS (HTTPS, sem redirecionamento), destino dos
relatórios DMARC (autorização externa), BIMI, DANE (TLSA) e DNS reverso dos MX. `MAIL_PROBE=0` desativa as conexões de rede
(porta 25 e política); se a porta 25 de saída estiver bloqueada na hospedagem, os itens de STARTTLS/certificado simplesmente
não aparecem e não afetam a nota.

## TLS: verificações avançadas
Algoritmo de assinatura, cadeia, prazo total do certificado (limites CA/B 398/200 dias), revogação (OCSP stapling, Must-Staple,
CRL), Certificate Transparency (SCTs embutidos), sigilo futuro (PFS), cifras fracas, curvas, HTTP/2 (ALPN), redirecionamento
HTTP→HTTPS e HSTS. Cada sonda é isolada: se uma falhar, só aquele item some do relatório.

## Status de nuvens e serviços (/status)
Painel com o que os fornecedores informam em páginas públicas (Google Cloud, AWS, Workspace; os demais aparecem como "sem fonte pública").
`/api/status` é independente do scanner: cache de 60 s, timeout por fonte, último dado bom por até 10 min (marcado como desatualizado).
Adaptadores em `src/status/adapters.js`; se uma fonte mudar de formato, só o adaptador dela precisa de ajuste. `STATUS_FETCH=0` desativa a leitura externa (testes).

## Glossário de segurança (/glossario)

Páginas estáticas, uma por verbete (46), geradas a partir de `src/glossario/*.js` por `node scripts/build-glossario.js` (o `sync-swa.sh` já roda isso). O resultado fica em `public/glossario/`, mais `sitemap.xml` e `glossario-mapa.js` (id da verificação → verbete, usado pelos links "O que é isso?" do relatório). Para criar ou editar um verbete, altere os dados, rode o gerador e faça commit dos arquivos gerados; `test/glossario.test.js` falha se estiverem desatualizados ou se uma verificação nova do Verifica ficar sem verbete. Os textos foram redigidos por IA e devem ser revisados por um profissional de segurança; as URLs de referência não foram verificadas automaticamente.

## Cookies e privacidade (aba orientativa)

`src/cookiecheck.js` abre a página inicial (com as mesmas travas SSRF), junta os `Set-Cookie` de todos os redirects e lê até 400 KB de HTML. Resultado: cookies recebidos antes do consentimento (classificação estimada pelo nome), atributos de segurança, validade, rastreadores conhecidos, plataformas de consentimento (Cookiebot, OneTrust, iubenda, Termly, CookieServe e outras) e links de política. **Não entra na nota geral** (`EXTRA` em `src/report.js`) e fala em indícios, não em conformidade com a LGPD. Limites: não vê cookies criados por JavaScript nem testa se o banner bloqueia os rastreadores; isso exigiria um navegador automatizado fora do Static Web Apps. Para incluir um rastreador ou plataforma, edite as listas `TRACKERS`, `CMPS` e `COOKIE_RULES` e acrescente um teste. Os valores dos cookies nunca são guardados nem exibidos.

## Consulta de IP (/ip)

`src/ipinfo.js` consulta, só por DNS, o ASN, o provedor, o bloco, o país de **registro** e o rDNS de um IP (serviço IP→ASN da Team Cymru; sem banco de geolocalização, portanto sem cidade). `GET /api/ip` devolve apenas o IP que o servidor enxerga (nenhum terceiro é consultado); `GET /api/ip?q=<ip|domínio>` faz a consulta completa, recusando endereços privados e reservados. Há cache de 10 min, limite de 30 req/min por IP e os logs não registram o IP consultado. O relatório de DNS ganhou o item informativo "Onde o site está hospedado" (fora da nota). Cidade/região exigiria um banco como o DB-IP Lite (CC BY 4.0) e uma biblioteca para lê-lo.

## Analisar e-mail suspeito (/analisar-email)

Página em que a pessoa cola o **cabeçalho** de um e-mail e recebe uma lista de **sinais de risco** (alto risco, atenção, sem sinais fortes). Não é um veredito: há falsos positivos e falsos negativos.

- **Leitura no navegador:** `public/emailhdr.js` (parser + regras) roda no cliente e também no Node (testes). O texto colado nunca vai em requisição; só o corpo até a primeira linha em branco é lido.
- **O que sai do navegador (opcional):** o IP que entregou a mensagem (`/api/ip?q=`) e o domínio do remetente (`/api/maildom?d=`, até 3 domínios: existe? SPF, DMARC, MX, só DNS). A caixa "analisar só no navegador" desliga as duas.
- **Confiança:** só o `Authentication-Results` (ou `Received-SPF`) do topo vale; linhas mais antigas podem ser forjadas. O IP de entrega vem do registro do provedor; os saltos mais antigos de `Received` são só pista.
- **Sinais:** SPF/DKIM/DMARC, alinhamento com o remetente visível, nome exibido com outro e-mail, domínio imitando marcas (lista em `MARCAS`), punycode, Reply-To, marcações de spam (X-Spam, SCL, Forefront), datas e ordem dos Received, domínio inexistente/sem DMARC, rDNS do servidor.
- **Fora desta versão:** análise do texto e dos links (MIME), idade do domínio (RDAP) e receber e-mail de teste (exige servidor MX próprio).
- Os dois endpoints são GET, com limite de 30/min por IP, e o log não registra IP nem domínios consultados.

## Domínios parecidos (/dominios-parecidos)

Gera até 160 variações do domínio (outras terminações, caracteres parecidos, letra a menos, letras trocadas, letra repetida, hífen, palavra acrescentada, tecla vizinha e letras de outro alfabeto em punycode) e faz **uma consulta MX por variação** (NXDOMAIN = livre; sem dados = registrada sem e-mail; com MX = registrada e recebe e-mail), mais uma consulta A nas registradas. Só DNS: nenhum dos domínios é acessado.

- `GET /api/lookalike?d=<dominio>`: limite de 6/min por IP, 20 consultas em paralelo, teto de 12 s (resposta marcada `incompleto`), cache de 10 min só para respostas completas. O log não registra o domínio consultado.
- Registrado não significa golpe. A lista cobre as variações mais comuns, não todas. Resolvedores que redirecionam NXDOMAIN (alguns provedores) podem gerar falsos "registrados".

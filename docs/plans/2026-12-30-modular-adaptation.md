# ARTEX Ultra — plano de evolução modular (2026-12-30)

Base: `markmini1234/ARTEX-Ultra`, commit `54b867d` (idêntico ao binário em `/opt/artex-ultra/artex`),
módulo Go `github.com/Autumn-27/artex`, SDK de agentes `github.com/Autumn-27/norma v0.4.4`.

## 0. Princípios de modularidade (para atualizar do upstream)

1. **Nada de fork pesado do core.** Cada capacidade nova mora em um pacote novo `ext/<nome>/`
   com seu próprio schema (`ext_*`), rotas (`/api/ext/<nome>/...`), settings e UI isolada.
2. **Pontos de enxerto mínimos e marcados.** O core recebe apenas hooks identificados com
   `// ARTEX-EXT(<módulo>)` em: `cmd/artex/main.go` (init), `server/server.go` (rotas/manager),
   `server/manager.go` (ciclo de vida), `agent/planner.go`/`worker.go` (prompt/eventos),
   `db/db.go` (executar `ext/schema.sql` após `schema.sql`).
3. **Schema append-only.** `db/schema.sql` (upstream) não é reescrito; novas tabelas vão em
   `ext/schema.sql` (idempotente, `CREATE TABLE IF NOT EXISTS`, prefixo `ext_`). Migrações
   futuras do upstream continuam aplicando normally.
4. **Feature flags por módulo** em `settings` (`ext.<modulo>.enabled`) + env, default off até
   validação; rollback = desligar flag.
5. **Frontend aditivo.** Páginas em `web/src/app/(main)/system/extensions/<modulo>/` e
   cliente em `web/src/lib/ext/<modulo>.ts`; sem editar componentes existentes salvo um item
   de menu marcado.
6. **Sincronização upstream:** `git remote add upstream …`; update = `git fetch upstream &&
   git rebase upstream/main` (ou merge), conflitos esperados só nos hooks marcados.
7. **Tudo testável por pacote** (`go test ./ext/...`), sem exigir nenhuma API externa (mocks/fakes).

## 1. Kernel de extensões (M0)

- Pacote `ext/kernel`: registro de módulos, interface `Module { Init(ctx, Deps) error; Routes() []Route; Close() }`.
- `ext/events`: barramento interno de eventos do grafo/HTTP (`node.created`, `node.updated`,
  `asset.created`, `finding.created`, `http.request`, `task.started/stopped`).
  Publicado por hooks finos no core (já existe broadcaster/atividade).
- `ext/schema.sql`: tabelas `ext_settings`, `ext_events`, `ext_*` por módulo.
- Tabela de settings do kernel: flags, permissões de operador, limites globais.

## 2. Executores de harness externos (M1) — padrão CAIRN

- Pacote `ext/executor`:
  - interface `Adapter { Name(); Health(ctx); Run(ctx, SessionSpec) (SessionResult, error); Resume?... }`
  - adapters: `claudecode`, `codex`, `pi`, `opencode` (CLI não interativo, JSON/JSONL).
  - `SessionSpec`: snapshot do grafo (YAML em arquivo, nunca argv), contexto/brief, scope,
    credenciais/proxy do task, timeout, cap de turnos/tokens, diretório de trabalho.
  - `SessionResult`: facts/intents/findings novos + transcrição + exit/elapsed.
- Execução em **container sandbox** (Kali/Ubuntu + CLI do harness + proxy de egress) ou
  **modo local** (host, para dev); isolamento read-only, sem docker.sock.
- Submissão estruturada: endpoint interno escopado `/api/ext/executor/submit` (token de
  sessão) + fallback parser JSONL; idempotência por `session_id`.
- Integração com o grafo existente: cada intent = 1 sessão; facts/findings entram como
  `exploration_nodes`/`findings`; suporte a `resume` quando o harness tiver.
- DB: `ext_executor_profiles`, `ext_executor_runs`, `ext_executor_messages` (resumo).
- API: `POST/GET /api/ext/executors/profiles`, `GET /api/ext/executors/runs`, `/health`.
- Perfil de agente no ARTEX pode apontar para `executor:<profile>` (worker nativo ou externo).

## 3. Protocolo do grafo: hints, reasoner, encerramento verificado (M2)

- **Hints**: novo `kind='hint'` (ou `ext_hints` + nó no grafo) injetado pelo operador, visível
  no snapshot do planner/workers; origens rastreadas; não viram intent automaticamente.
- **Reasoner/planner** pode **dropar/cancelar** intents (`delete_reason` já existente) e
  propor até N intents por rodada citando facts; histórico preservado para auditoria.
- **Encerramento verificado** (`ext/verifier`):
  - `goal done`/`task done` só aceito com matriz de cobertura satisfeita
    (assets × rotas/endpoints × classes de fraqueza × contas A/B) e/ou validador
    independente; worker não declara `complete` sozinho.
  - Gate de evidência: finding `confirmed` exige request/response HTTP cru, script de PoC
    ataque+controle 2×, impacto incremental; caso contrário `pending`/`draft`.
- **Seeding determinístico** (`ext/seeder`): intents por família de fraqueza/OWASP + rotas
  do mapa de superfície, prioridade alta; planner adaptativo continua.
- **Deadline/time budget** por task e por intent; cobrança de cobertura incompleta bloqueia
  encerramento prematuro (lição ARTEX/CAIRN/MindFort).

## 4. Evidência, curadoria e "observed but unreported" (M3)

- **Curadoria** (`ext/curation`): dedupe por fingerprint (rota+classe+params+contexto de
  auth), merge/update de findings, backfill de evidência vazia, retest.
- **Minerador de evidência** (`ext/intel`): varre transcripts, HTTP traffic e findings para
  detectar sinais observados não reportados (500/stack, dado cross-tenant, token em URL,
  bypass de auth etc.) e cria `fact`/candidato para o planner revisar.
- **Redaction** (`ext/redact`): middleware de transcripts/artefatos/notificações para
  senha/token/cookie/API key (regex + padrões configuráveis), antes de gravar/exportar.
- **Sumarizador**: parâmetros ajustáveis (trigger de contexto, histórico retido, reasoning
  off, cap de tool calls) expostos em settings; defaults melhores que o atual.

## 5. Controles duros de plataforma (M4)

- `ext/policy`:
  - allowlist de egress/escopo obrigatória para sandboxes e tools (proxy dedicado por task);
    nega por default; rate limit por alvo;
  - caps configuráveis: requests por alvo/host, mutações destrutivas, leitura cross-tenant,
    limites financeiros/valores por tipo de ação (DSL declarativa);
  - contadores em tempo real via intercept/proxy; violação = bloqueio + evento de auditoria;
  - scope guard também na API de ferramentas (não só prompt).
- Integra com `traffic`, `guard`, `security/policy` e `intercept` existentes.

## 6. Recon pesado e distribuído (M5)

**Objetivo:** rodar recon contínuo em background, pesado, paralelo, com pool de proxies
(residencial/servidor/mobile), wordlists/ profundidade altas no mesmo tempo, e re-disparo
reativo quando agentes/HTTP discoverem novos ativos.

- Pacote `ext/recon` (serviço interno ao ARTeX; opcional sidecar para escalar):
  - **Job queue** durável: `ext_recon_jobs` (task/company, tipo, alvo, depth profile,
    state, attempts, next_run, budget), `ext_recon_runs`, `ext_recon_results`.
  - **Tipos**: `dns/subdomain_enum` (subfinder/amass/dnsx), `probe` (httpx), `crawl`
    (katana/playwright), `content_discovery` (ffuf/feroxbuster/gobuster), `vuln_scan`
    (nuclei), `param_discovery` (arjun-like), `tls/port` (opcional).
  - **Wordlists** (`ext_wordlists`): nome, tipo, path/URL, tamanho, hash; tiers
    light/default/deep/full; cache local; atualização versionada.
  - **Depth profiles** (`ext_recon_profiles`): conjunto de ferramentas + wordlist tier +
    concorrência + rate limit + max depth; default por task/company; override por API/UI.
  - **Proxy pool** (`ext_proxies`): tipo `residential|server|mobile|direct`, endpoint,
    auth (secret ref), label/região, concorrência máxima, health score, cooldown,
    rotação chaveada por job; assignment por company/task; fallback. Integra com
    `traffic.ValidateProxyURL` e o proxyhub/arquivos existentes.
  - **Scheduler**: concorrência global configurável; fair-share por task; roda
    independente dos slots de agentes (background, como o OpenHack); pausa/retoma;
    checkpoints e resume; limites de carga do host (governor existente) e respeito a scope.
  - **Normalização**: cada resultado vira `assets` + `exploration_nodes` (fact) + edge,
    com dedupe canônico; descobertas relevantes geram evento `asset.created`/`endpoint.created`.
  - **Loop reativo**: `ext/events` assina novos assets/endpoints/params (de agentes, traffic
    ou recon). Nova superfície → enfileira delta recon:
    host/subdomínio novo → light/full conforme perfil; novo caminho → content_discovery
    (wordlist deep) + probe; novo param → param_discovery; findings candidatos entram como
    facts/intents para o planner validar.
  - **API/UI**: `/api/ext/recon/{profiles,proxies,wordlists,jobs,runs,stats}` + página
    "Recon" com fila, throughput, proxies saudáveis, descobertas e reatividade.
- Riscos/guardas: escopo estrito (scope.yaml/company_scope), rate limit por alvo,
  orçamento de requests por task, sem DoS; proxies testados antes de entrar no pool;
  logs sem segredos.

## 7. Navegador interceptador nativo + perfis + binário stealth (M6)

- Pacote `ext/browser`:
  - **Driver nativo in-process** (CDP/Playwright) reutilizando `intercept` (go-mitmproxy)
    e `traffic` para captura; tools do agente: navegar, snapshot, screenshot, eval,
    interceptar/alterar request/response, replay.
  - **Perfis de navegador** (`ext_browser_profiles`): UA, viewport, locale/timezone,
    proxy (none / proxy pool class), fingerprint flags, persistência de cookies/storage
    por perfil/task, diretório isolado, cleanup.
  - **Binário configurável**: seleção por env (`ARTEX_BROWSER_BIN`) ou perfil:
    Chrome/Chromium do sistema **ou** builds stealth (ex.: cloakbrowser/patched Chromium),
    com flags de stealth (webdriver, CDP leak, canvas/webgl, headless new).
    Status/health do binário exposto na UI/API.
  - Seleção por agente/task/perfil; isolamento por task; captura no `traffic` com labels
    de task/intent/finding; screenshots anexados ao finding.
- API/UI: `/api/ext/browser/{profiles,binaries,sessions}` + página System → Browser.

## 8. MCP/tools curados & skills (M7)

- Catálogo enxuto de MCP/tools por perfil de agente (evitar 150 tools e o modelo usar curl);
  descoberta orientada pelo grafo; métricas de uso (`tool_usage`/`skill_usage`).
- Presets de visibilidade de skills por agente (worker/planner/auto/pentest) + ranking
  de nunca usadas; já existe base (`agent_skill_visibility`, `skill_usage`).

## 9. Auditoria, replay e DAG export (M8)

- Export do grafo por task em JSON/Graphviz; timeline de intents/facts/findings; diff entre
  runs; replay de sessão de executor; página de cobertura (OWASP × superfície × contas).
- Modo cooperativo: múltiplos executores (nativo + harnesses externos) na mesma task em
  intents distintas citando os mesmos facts; limite de slots por projeto.

## 10. Convenções transversais

- Go: `ext/<modulo>` com `go test` próprio, sem importar `cmd`; dependências via interfaces
  em `ext/kernel`; erros/logs sem segredos; context timeouts.
- DB: `ext/schema.sql` idempotente, executado depois do `schema.sql` no boot.
- API: sob `/api/ext/...`, autenticação existente; tokens de sessão escopados e expirados.
- UI: componentes aditivos, i18n nos 5 idiomas suportados.
- Deploy: build `CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags ...` como hoje;
  config por env/settings; sem backups de config.
- Testes obrigatórios por módulo: unitários + integração leve; smoke no viet em porta
  alternativa antes de promover.

## 11. Ordem de implementação sugerida

1. **M0 kernel + M1 executores** (fundação; habilita harness externo com baixo risco).
2. **M2 hints + encerramento verificado + seeding + budget** (mata early-stop/ociosidade).
3. **M3 gate de evidência/curadoria/redaction/minerador**.
4. **M4 controles duros (proxy allowlist/rate limit/caps)**.
5. **M6 browser nativo/perfis/stealth** (alto valor operacional, independente do recon).
6. **M5 recon distribuído/reativo** (maior módulo; depende de M0 events + M4 policy).
7. **M7 cerejas (MCP/skills) + M8 auditoria/replay**.

Cada milestone entregue atrás de feature flag, com teste e rollback; merge no fork
`markmini1234/ARTEX-Ultra` em commits separados por módulo para facilitar rebase futuro.

# M365 Access Lifecycle Orchestrator

[![CI & Security Checks](https://github.com/LucasKrv/m365-access-lifecycle-orchestrator/actions/workflows/ci.yml/badge.svg)](https://github.com/LucasKrv/m365-access-lifecycle-orchestrator/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED)

Orquestrador de ciclo de vida de identidades (**IAM / SOAR**) em Python que automatiza o bloqueio temporário (férias, licenças, afastamentos ou desligamentos) e a reativação de contas no **Microsoft Entra ID / Microsoft 365** a partir de tickets abertos pelo RH no **MoviDesk**.

O serviço combina **FastAPI**, **APScheduler persistente em SQLite**, **Microsoft Graph API**, **Adaptive Cards no Microsoft Teams** e **trilha de auditoria no MoviDesk**, com controles rigorosos de segurança (**Anti-Lockout**, **Revogação Imediata de Sessões** e **Dry-Run Mode**).

---

## Arquitetura

```mermaid
flowchart LR
    RH["RH / MoviDesk Ticket\n(GESTÃO DE ACESSO / BLOQUEIO DE ACESSO?)"] -->|"HTTP POST + X-Webhook-Token"| API["FastAPI Orchestrator\n/webhooks/movidesk/access-schedule"]
    API -->|"Validação HMAC + Escopo + Datas\n(America/Sao_Paulo)"| SCHED["APScheduler\nSQLAlchemyJobStore (SQLite)"]
    SCHED -->|"1. Guardrail Anti-Lockout\nGET /users/{upn}/memberOf"| GRAPH["Microsoft Graph API\n(Entra ID App-Only)"]
    GRAPH -->|"2. Bloqueio + Contenção\nPATCH accountEnabled=false\nPOST revokeSignInSessions"| GRAPH
    GRAPH -->|"3. Reativação Agendada\nPATCH accountEnabled=true"| GRAPH
    SCHED -->|"Adaptive Cards\n(Info / Warning / High Severity)"| TEAMS["Microsoft Teams\nCanal de Infraestrutura / SecOps"]
    SCHED -->|"Notas Internas de Auditoria\nPATCH /public/v1/tickets"| MOVI["MoviDesk API"]
```

---

## Controles de Segurança (Guardrails)

1. **Autenticação de Webhook em Tempo Constante:** O cabeçalho `X-Webhook-Token` é validado com `hmac.compare_digest` contra `MOVIDESK_WEBHOOK_SECRET`, prevenindo *timing attacks*. Requisições inválidas retornam `HTTP 401`.
2. **Proteção Anti-Lockout (Contas Privilegiadas):** Antes de qualquer bloqueio, o orquestrador consulta `GET /v1.0/users/{upn}/memberOf` no Microsoft Graph e verifica a lista estática `PROTECTED_UPNS`. Se a conta possuir qualquer `#microsoft.graph.directoryRole` ativo (ex.: *Global Administrator*, *Privileged Role Administrator*, *User Administrator*) ou estiver protegida, o bloqueio automático é **abortado**, um alerta de severidade alta é enviado ao Teams e uma nota interna é gravada no MoviDesk exigindo aprovação manual de 2º nível.
3. **Contenção Imediata (`revokeSignInSessions`):** Todo bloqueio (`accountEnabled: false`) dispara imediatamente `POST /v1.0/users/{upn}/revokeSignInSessions` para invalidar *refresh tokens* e sessões ativas.
4. **Modo Simulação (`DRY_RUN=true`):** Permite validar todo o fluxo localmente sem alterar contas reais no tenant.
5. **Container Hardening:** O `Dockerfile` executa com usuário não-root (`appuser`) e o `docker-compose.yml` aplica `no-new-privileges:true` e `read_only: true` (com volume apenas para `/app/data`).

---

## Permissões Mínimas no Microsoft Entra ID (Least Privilege)

Crie um **App Registration** no Microsoft Entra ID com autenticação **App-Only (`client_credentials`)** e conceda **apenas** as permissões de aplicativo (*Application Permissions*) abaixo, com *Admin Consent*:

| Permissão (Microsoft Graph) | Tipo | Finalidade |
| :--- | :--- | :--- |
| `User.ReadWrite.All` | Application | Atualizar `accountEnabled` (`false`/`true`) e executar `revokeSignInSessions` |
| `Directory.Read.All` | Application | Consultar `/users/{upn}/memberOf` para identificar `#microsoft.graph.directoryRole` (Guardrail Anti-Lockout) |

> **Recomendação de Produção:** Considere restringir o escopo usando *Administrative Units* quando aplicável e rotacionar o `AZURE_CLIENT_SECRET` periodicamente via Key Vault / Secrets Manager.

---

## Configuração do Gatilho no MoviDesk

1. Acesse **Configurações > Automação > Gatilhos** no MoviDesk.
2. Crie um novo gatilho com a condição:
   - **Ticket é:** Criado (ou Atualizado)
   - **Categoria:** Igual a `GESTÃO DE ACESSO`
   - **Serviço / Subcatálogo:** Contém `BLOQUEIO DE ACESSO`
3. Em **Ações**, selecione **Acionar um Webhook**:
   - **URL:** `https://<seu-dominio>/webhooks/movidesk/access-schedule`
   - **Método:** `POST`
   - **Cabeçalho Customizado:** `X-Webhook-Token: <valor-de-MOVIDESK_WEBHOOK_SECRET>`
4. Certifique-se de que os campos adicionais do formulário correspondam às variáveis do `.env`:
   - `MOVIDESK_FIELD_EMAIL` (padrão: `E-mail corporativo`)
   - `MOVIDESK_FIELD_START_DATE` (padrão: `Data de Início do Período`)
   - `MOVIDESK_FIELD_END_DATE` (padrão: `Data de Fim do Período` — opcional)

---

## Configuração do Workflow no Microsoft Teams

1. No canal da equipe de **Infraestrutura / SecOps** no Microsoft Teams, clique em **... > Workflows** (Fluxos de Trabalho).
2. Selecione o modelo **"Post to a channel when a webhook request is received"** (*Postar em um canal quando uma solicitação de webhook for recebida*).
3. Copie a URL gerada e configure-a em `TEAMS_WEBHOOK_URL` no seu `.env`.

---

## Como Executar Localmente

### 1. Clonar e configurar variáveis de ambiente

```bash
cp .env.example .env
# Edite o .env (por padrão DRY_RUN=true já vem habilitado para testes seguros)
```

### 2. Executar com Python (venv)

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### 3. Executar com Docker Compose

```bash
docker compose up --build -d
```

---

## Testes Locais com `curl`

### Verificar saúde do serviço (`GET /health`)

```bash
curl -s http://localhost:8000/health | jq
```

### Simular webhook do MoviDesk (`POST /webhooks/movidesk/access-schedule`)

```bash
curl -X POST http://localhost:8000/webhooks/movidesk/access-schedule \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Token: replace-with-a-strong-random-secret-token" \
  -d @examples/movidesk_sample_payload.json
```

### Listar agendamentos persistidos no SQLite (`GET /jobs`)

```bash
curl -s http://localhost:8000/jobs | jq
```

---

## Executar Suíte de Testes (`pytest`)

```bash
pytest -v
```

Os testes cobrem validação HMAC do webhook, filtro de escopo, tratamento de datas com fuso `America/Sao_Paulo`, bloqueio sem data de fim (aviso de desbloqueio manual), execução imediata dentro da margem de 2 minutos, proteção Anti-Lockout (`PROTECTED_UPNS` e `#microsoft.graph.directoryRole`), revogação de sessões e modo `DRY_RUN`.

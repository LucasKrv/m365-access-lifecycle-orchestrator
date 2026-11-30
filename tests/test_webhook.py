"""Unit tests for MoviDesk webhook authentication, scope filtering, and scheduling."""

from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.main import create_app


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "test_lifecycle.db"
    return Settings(
        movidesk_webhook_secret="super-secret-test-token",
        dry_run=True,
        database_url=f"sqlite:///{db_file.as_posix()}",
        timezone="America/Sao_Paulo",
        default_block_time="09:00",
        default_unblock_time="18:00",
        immediate_execution_margin_minutes=2,
        azure_tenant_id="",
    )


@pytest_asyncio.fixture
async def async_client(test_settings: Settings):
    app = create_app(settings_provider=lambda: test_settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client


def _build_payload(
    *,
    ticket_id: int = 1042,
    category: str = "GESTÃO DE ACESSO",
    subcatalog: str = "BLOQUEIO DE ACESSO?",
    email: str = "colaborador.teste@contoso.com",
    start_date: str = "2099-12-01",
    end_date: str | None = "2099-12-15",
) -> dict:
    custom_fields = [
        {"customFieldName": "E-mail corporativo", "value": email},
        {"customFieldName": "Data de Início do Período", "value": start_date},
    ]
    if end_date is not None:
        custom_fields.append({"customFieldName": "Data de Fim do Período", "value": end_date})

    return {
        "id": ticket_id,
        "subject": "Solicitação de Férias - Bloqueio Temporário",
        "category": category,
        "serviceFirstLevel": "Segurança da Informação",
        "serviceSecondLevel": subcatalog,
        "customFieldValues": custom_fields,
    }


@pytest.mark.asyncio
async def test_health_endpoint(async_client: AsyncClient) -> None:
    resp = await async_client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["dry_run"] is True
    assert body["timezone"] == "America/Sao_Paulo"


@pytest.mark.asyncio
async def test_webhook_rejects_missing_or_invalid_token(async_client: AsyncClient) -> None:
    payload = _build_payload()

    resp_missing = await async_client.post("/webhooks/movidesk/access-schedule", json=payload)
    assert resp_missing.status_code == 401

    resp_invalid = await async_client.post(
        "/webhooks/movidesk/access-schedule",
        json=payload,
        headers={"X-Webhook-Token": "wrong-token"},
    )
    assert resp_invalid.status_code == 401


@pytest.mark.asyncio
async def test_webhook_ignores_out_of_scope_ticket(async_client: AsyncClient) -> None:
    payload = _build_payload(category="SUPORTE TI", subcatalog="RESET DE SENHA")
    resp = await async_client.post(
        "/webhooks/movidesk/access-schedule",
        json=payload,
        headers={"X-Webhook-Token": "super-secret-test-token"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ignored"


@pytest.mark.asyncio
async def test_webhook_schedules_block_and_unblock_with_default_times(
    async_client: AsyncClient,
) -> None:
    payload = _build_payload(
        ticket_id=2001,
        start_date="10/12/2099",
        end_date="20/12/2099",
    )
    resp = await async_client.post(
        "/webhooks/movidesk/access-schedule",
        json=payload,
        headers={"X-Webhook-Token": "super-secret-test-token"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "processed"
    assert body["block_mode"] == "scheduled"
    assert "T09:00:00" in body["block_scheduled_for"]
    assert "T18:00:00" in body["unblock_scheduled_for"]

    jobs_resp = await async_client.get("/jobs")
    assert jobs_resp.status_code == 200
    job_ids = {job["job_id"] for job in jobs_resp.json()}
    assert "block_2001_colaborador.teste@contoso.com" in job_ids
    assert "unblock_2001_colaborador.teste@contoso.com" in job_ids


@pytest.mark.asyncio
async def test_webhook_without_end_date_schedules_only_block_and_notifies_manual_unblock(
    async_client: AsyncClient,
) -> None:
    payload = _build_payload(
        ticket_id=2002,
        start_date="2099-12-10T10:30:00-03:00",
        end_date=None,
    )
    with (
        patch("app.main.TeamsClient.send_notification", new_callable=AsyncMock) as mock_teams,
        patch("app.main.MoviDeskClient.add_internal_note", new_callable=AsyncMock) as mock_movidesk,
    ):
        resp = await async_client.post(
            "/webhooks/movidesk/access-schedule",
            json=payload,
            headers={"X-Webhook-Token": "super-secret-test-token"},
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "processed"
    assert body["unblock_scheduled_for"] is None
    assert "manual" in body["message"].lower()

    mock_teams.assert_awaited_once()
    assert "manual" in mock_teams.call_args.kwargs["summary"].lower()
    mock_movidesk.assert_awaited_once()
    assert "manual" in mock_movidesk.call_args.kwargs["note"].lower()

    jobs_resp = await async_client.get("/jobs")
    job_ids = {job["job_id"] for job in jobs_resp.json()}
    assert "block_2002_colaborador.teste@contoso.com" in job_ids
    assert "unblock_2002_colaborador.teste@contoso.com" not in job_ids


@pytest.mark.asyncio
async def test_webhook_executes_block_immediately_when_start_within_margin(
    async_client: AsyncClient,
    test_settings: Settings,
) -> None:
    now_sp = datetime.now(test_settings.tzinfo)
    near_start = (now_sp + timedelta(minutes=1)).isoformat()
    future_end = (now_sp + timedelta(days=5)).isoformat()

    payload = _build_payload(
        ticket_id=2003,
        start_date=near_start,
        end_date=future_end,
    )
    resp = await async_client.post(
        "/webhooks/movidesk/access-schedule",
        json=payload,
        headers={"X-Webhook-Token": "super-secret-test-token"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "processed"
    assert body["block_mode"] == "immediate"
    assert body["unblock_scheduled_for"] is not None


@pytest.mark.asyncio
async def test_root_redirects_to_docs(async_client: AsyncClient) -> None:
    resp = await async_client.get("/", follow_redirects=False)
    assert resp.status_code in (302, 307)
    assert resp.headers["location"] == "/docs"


@pytest.mark.asyncio
async def test_cancel_scheduled_job_endpoint(async_client: AsyncClient) -> None:
    payload = _build_payload(
        ticket_id=3001,
        start_date="10/12/2099",
        end_date="20/12/2099",
    )
    await async_client.post(
        "/webhooks/movidesk/access-schedule",
        json=payload,
        headers={"X-Webhook-Token": "super-secret-test-token"},
    )

    job_id = "block_3001_colaborador.teste@contoso.com"

    # Must reject unauthenticated DELETE
    unauth = await async_client.delete(f"/jobs/{job_id}")
    assert unauth.status_code == 401

    # Authenticated DELETE succeeds
    deleted = await async_client.delete(
        f"/jobs/{job_id}",
        headers={"X-Webhook-Token": "super-secret-test-token"},
    )
    assert deleted.status_code == 200
    assert deleted.json()["status"] == "cancelled"

    # Second DELETE returns 404
    not_found = await async_client.delete(
        f"/jobs/{job_id}",
        headers={"X-Webhook-Token": "super-secret-test-token"},
    )
    assert not_found.status_code == 404

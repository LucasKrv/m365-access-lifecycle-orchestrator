"""Unit tests for security guardrails: anti-lockout, session revocation, and dry-run."""

from unittest.mock import AsyncMock

import httpx
import pytest

from app.config import Settings
from app.graph_client import GraphClient
from app.movidesk_client import MoviDeskClient
from app.scheduler import execute_block_job
from app.teams_client import TeamsClient


def _make_live_settings(protected_upns: str = "breakglass@contoso.com") -> Settings:
    return Settings(
        dry_run=False,
        azure_tenant_id="11111111-1111-1111-1111-111111111111",
        azure_client_id="22222222-2222-2222-2222-222222222222",
        azure_client_secret="fake-secret",
        protected_upns=protected_upns,
        movidesk_api_token="fake-movidesk-token",
        teams_webhook_url="https://example.invalid/teams-webhook",
    )


@pytest.mark.asyncio
async def test_anti_lockout_aborts_protected_upn_and_alerts_secops() -> None:
    settings = _make_live_settings(protected_upns="breakglass@contoso.com")
    called_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        called_urls.append(str(request.url))
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        graph = GraphClient(settings, http_client=http_client)
        movidesk = MoviDeskClient(settings)
        movidesk.add_internal_note = AsyncMock(return_value=True)
        teams = TeamsClient(settings)
        teams.send_notification = AsyncMock(return_value=True)

        result = await execute_block_job(
            ticket_id=9001,
            target_upn="breakglass@contoso.com",
            settings=settings,
            graph_client=graph,
            movidesk_client=movidesk,
            teams_client=teams,
        )

    assert result.aborted is True
    assert result.success is False
    assert called_urls == []  # No Graph mutation or token call made

    teams.send_notification.assert_awaited_once()
    assert teams.send_notification.call_args.kwargs["severity"] == "high"
    movidesk.add_internal_note.assert_awaited_once()
    assert "2º nível" in movidesk.add_internal_note.call_args.kwargs["note"]


@pytest.mark.asyncio
async def test_anti_lockout_aborts_user_with_directory_role() -> None:
    settings = _make_live_settings()
    requests_log: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_log.append((request.method, str(request.url)))
        if "oauth2/v2.0/token" in str(request.url):
            return httpx.Response(200, json={"access_token": "mock-token", "expires_in": 3600})
        if "/memberOf" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "@odata.type": "#microsoft.graph.group",
                            "displayName": "All Employees",
                        },
                        {
                            "@odata.type": "#microsoft.graph.directoryRole",
                            "displayName": "Global Administrator",
                        },
                    ]
                },
            )
        return httpx.Response(500, json={"error": "Should not mutate privileged user"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        graph = GraphClient(settings, http_client=http_client)
        movidesk = MoviDeskClient(settings)
        movidesk.add_internal_note = AsyncMock(return_value=True)
        teams = TeamsClient(settings)
        teams.send_notification = AsyncMock(return_value=True)

        result = await execute_block_job(
            ticket_id=9002,
            target_upn="admin.user@contoso.com",
            settings=settings,
            graph_client=graph,
            movidesk_client=movidesk,
            teams_client=teams,
        )

    assert result.aborted is True
    assert result.success is False
    assert "Global Administrator" in result.active_roles
    # Ensure PATCH and revokeSignInSessions were NEVER called
    methods = [method for method, _ in requests_log]
    assert "PATCH" not in methods
    assert not any("revokeSignInSessions" in url for _, url in requests_log)

    teams.send_notification.assert_awaited_once()
    assert teams.send_notification.call_args.kwargs["severity"] == "high"
    movidesk.add_internal_note.assert_awaited_once()


@pytest.mark.asyncio
async def test_standard_user_block_disables_account_and_revokes_sessions() -> None:
    settings = _make_live_settings()
    requests_log: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_log.append((request.method, str(request.url)))
        if "oauth2/v2.0/token" in str(request.url):
            return httpx.Response(200, json={"access_token": "mock-token", "expires_in": 3600})
        if "/memberOf" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "@odata.type": "#microsoft.graph.group",
                            "displayName": "Sales Team",
                        }
                    ]
                },
            )
        if request.method == "PATCH" and "/users/" in str(request.url):
            assert request.read() == b'{"accountEnabled":false}'
            return httpx.Response(204)
        if request.method == "POST" and "/revokeSignInSessions" in str(request.url):
            return httpx.Response(200, json={"value": True})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        graph = GraphClient(settings, http_client=http_client)
        result = await graph.disable_user_and_revoke_sessions("maria.silva@contoso.com")

    assert result.success is True
    assert result.aborted is False
    assert result.sessions_revoked is True
    assert any(m == "PATCH" for m, _ in requests_log)
    assert any(m == "POST" and "revokeSignInSessions" in u for m, u in requests_log)


@pytest.mark.asyncio
async def test_dry_run_mode_does_not_call_graph_mutations() -> None:
    settings = Settings(dry_run=True, azure_tenant_id="", protected_upns="")
    called_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        called_urls.append(str(request.url))
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        graph = GraphClient(settings, http_client=http_client)
        block_res = await graph.disable_user_and_revoke_sessions("joao.souza@contoso.com")
        unblock_res = await graph.enable_user("joao.souza@contoso.com")

    assert block_res.success is True
    assert block_res.dry_run is True
    assert unblock_res.success is True
    assert unblock_res.dry_run is True
    assert called_urls == []


@pytest.mark.asyncio
async def test_graph_client_retries_on_429_and_503() -> None:
    settings = _make_live_settings()
    patch_attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal patch_attempts
        if "oauth2/v2.0/token" in str(request.url):
            return httpx.Response(200, json={"access_token": "mock-token", "expires_in": 3600})
        if request.method == "PATCH":
            patch_attempts += 1
            if patch_attempts == 1:
                return httpx.Response(429, headers={"Retry-After": "0"})
            if patch_attempts == 2:
                return httpx.Response(503)
            return httpx.Response(204)
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        graph = GraphClient(
            settings,
            http_client=http_client,
            max_retries=3,
            backoff_base_seconds=0.01,
        )
        res = await graph.enable_user("maria.silva@contoso.com")

    assert res.success is True
    assert patch_attempts == 3

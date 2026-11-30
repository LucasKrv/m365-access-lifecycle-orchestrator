"""Microsoft Graph API client (App-Only / client_credentials) with anti-lockout guardrails."""

import logging
import time
from urllib.parse import quote

import httpx

from app.config import Settings
from app.schemas import GraphActionResult, PrivilegedCheckResult

logger = logging.getLogger(__name__)

GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"
DIRECTORY_ROLE_ODATA_TYPE = "#microsoft.graph.directoryRole"


class GraphClient:
    """Async Microsoft Graph client for Entra ID user lifecycle operations."""

    def __init__(self, settings: Settings, http_client: httpx.AsyncClient | None = None) -> None:
        self._settings = settings
        self._http_client = http_client
        self._access_token: str | None = None
        self._token_expires_at: float = 0.0

    async def _get_token(self, client: httpx.AsyncClient) -> str:
        """Acquire or return cached OAuth2 App-Only token using client_credentials."""
        now = time.monotonic()
        if self._access_token and now < self._token_expires_at - 60:
            return self._access_token

        token_url = (
            f"https://login.microsoftonline.com/{self._settings.azure_tenant_id}/oauth2/v2.0/token"
        )
        payload = {
            "client_id": self._settings.azure_client_id,
            "client_secret": self._settings.azure_client_secret,
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        }
        response = await client.post(token_url, data=payload, timeout=15.0)
        response.raise_for_status()
        data = response.json()
        self._access_token = data["access_token"]
        expires_in = int(data.get("expires_in", 3600))
        self._token_expires_at = now + expires_in
        return self._access_token

    async def _auth_headers(self, client: httpx.AsyncClient) -> dict[str, str]:
        token = await self._get_token(client)
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

    async def check_privileged_account(self, upn: str) -> PrivilegedCheckResult:
        """
        Verify whether a user is protected against automated lockout.

        Checks:
        1. Static exclusion list (`PROTECTED_UPNS` in `.env`).
        2. Active Entra ID Directory Roles via `GET /v1.0/users/{upn}/memberOf`.
        """
        normalized_upn = upn.strip().lower()
        if normalized_upn in self._settings.protected_upns_set:
            logger.warning("Anti-lockout triggered: %s is in PROTECTED_UPNS.", normalized_upn)
            return PrivilegedCheckResult(
                upn=normalized_upn,
                is_privileged=True,
                reason="UPN is explicitly listed in PROTECTED_UPNS exclusion list.",
                active_roles=[],
            )

        if self._settings.dry_run and not self._settings.azure_tenant_id:
            logger.info("[DRY-RUN] Skipping live Graph memberOf lookup for %s (no tenant configured).", normalized_upn)
            return PrivilegedCheckResult(upn=normalized_upn, is_privileged=False)

        encoded_upn = quote(normalized_upn, safe="")
        url = f"{GRAPH_BASE_URL}/users/{encoded_upn}/memberOf"

        async def _query(client: httpx.AsyncClient) -> list[str]:
            headers = await self._auth_headers(client)
            roles: list[str] = []
            next_url: str | None = url
            while next_url:
                resp = await client.get(next_url, headers=headers, timeout=15.0)
                resp.raise_for_status()
                body = resp.json()
                for entry in body.get("value", []):
                    if entry.get("@odata.type") == DIRECTORY_ROLE_ODATA_TYPE:
                        role_name = entry.get("displayName") or entry.get("id") or "Unknown DirectoryRole"
                        roles.append(role_name)
                next_url = body.get("@odata.nextLink")
            return roles

        if self._http_client is not None:
            active_roles = await _query(self._http_client)
        else:
            async with httpx.AsyncClient() as client:
                active_roles = await _query(client)

        if active_roles:
            logger.warning(
                "Anti-lockout triggered: %s holds active directory roles: %s",
                normalized_upn,
                ", ".join(active_roles),
            )
            return PrivilegedCheckResult(
                upn=normalized_upn,
                is_privileged=True,
                reason=f"User holds active Entra ID directory roles: {', '.join(active_roles)}",
                active_roles=active_roles,
            )

        return PrivilegedCheckResult(upn=normalized_upn, is_privileged=False)

    async def disable_user_and_revoke_sessions(self, upn: str) -> GraphActionResult:
        """
        Disable a user account (`accountEnabled: false`) and immediately revoke sign-in sessions.

        Enforces the anti-lockout guardrail before executing any mutation.
        """
        normalized_upn = upn.strip().lower()
        privilege_check = await self.check_privileged_account(normalized_upn)
        if privilege_check.is_privileged:
            return GraphActionResult(
                upn=normalized_upn,
                action="block",
                success=False,
                aborted=True,
                dry_run=self._settings.dry_run,
                sessions_revoked=False,
                message=privilege_check.reason or "Privileged account protection triggered.",
                active_roles=privilege_check.active_roles,
            )

        if self._settings.dry_run:
            logger.info(
                "[DRY-RUN] Would disable user %s (accountEnabled=false) and call revokeSignInSessions.",
                normalized_upn,
            )
            return GraphActionResult(
                upn=normalized_upn,
                action="block",
                success=True,
                aborted=False,
                dry_run=True,
                sessions_revoked=True,
                message="[DRY-RUN] Simulated account disable and session revocation.",
            )

        encoded_upn = quote(normalized_upn, safe="")
        user_url = f"{GRAPH_BASE_URL}/users/{encoded_upn}"
        revoke_url = f"{GRAPH_BASE_URL}/users/{encoded_upn}/revokeSignInSessions"

        async def _execute(client: httpx.AsyncClient) -> None:
            headers = await self._auth_headers(client)
            patch_resp = await client.patch(
                user_url,
                headers=headers,
                json={"accountEnabled": False},
                timeout=15.0,
            )
            patch_resp.raise_for_status()

            revoke_resp = await client.post(revoke_url, headers=headers, timeout=15.0)
            revoke_resp.raise_for_status()

        if self._http_client is not None:
            await _execute(self._http_client)
        else:
            async with httpx.AsyncClient() as client:
                await _execute(client)

        logger.info("Disabled user %s and revoked all active sign-in sessions.", normalized_upn)
        return GraphActionResult(
            upn=normalized_upn,
            action="block",
            success=True,
            aborted=False,
            dry_run=False,
            sessions_revoked=True,
            message="Account disabled (accountEnabled=false) and active sign-in sessions revoked.",
        )

    async def enable_user(self, upn: str) -> GraphActionResult:
        """Re-enable a user account (`accountEnabled: true`)."""
        normalized_upn = upn.strip().lower()

        if self._settings.dry_run:
            logger.info("[DRY-RUN] Would re-enable user %s (accountEnabled=true).", normalized_upn)
            return GraphActionResult(
                upn=normalized_upn,
                action="unblock",
                success=True,
                aborted=False,
                dry_run=True,
                sessions_revoked=False,
                message="[DRY-RUN] Simulated account reactivation.",
            )

        encoded_upn = quote(normalized_upn, safe="")
        user_url = f"{GRAPH_BASE_URL}/users/{encoded_upn}"

        async def _execute(client: httpx.AsyncClient) -> None:
            headers = await self._auth_headers(client)
            resp = await client.patch(
                user_url,
                headers=headers,
                json={"accountEnabled": True},
                timeout=15.0,
            )
            resp.raise_for_status()

        if self._http_client is not None:
            await _execute(self._http_client)
        else:
            async with httpx.AsyncClient() as client:
                await _execute(client)

        logger.info("Re-enabled user %s (accountEnabled=true).", normalized_upn)
        return GraphActionResult(
            upn=normalized_upn,
            action="unblock",
            success=True,
            aborted=False,
            dry_run=False,
            sessions_revoked=False,
            message="Account re-enabled (accountEnabled=true).",
        )

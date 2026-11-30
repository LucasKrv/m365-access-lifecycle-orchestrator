"""FastAPI application entrypoint for M365 Access Lifecycle Orchestrator."""

import hmac
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.responses import RedirectResponse

from app import __version__
from app.config import Settings, get_settings
from app.logging_config import configure_json_logging
from app.movidesk_client import MoviDeskClient
from app.scheduler import AccessLifecycleScheduler, execute_block_job
from app.schemas import (
    MoviDeskWebhookPayload,
    ScheduledJobInfo,
    WebhookResponse,
    parse_movidesk_datetime,
)
from app.teams_client import TeamsClient

configure_json_logging()
logger = logging.getLogger(__name__)


def _create_lifespan(settings_provider=get_settings):
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        settings = settings_provider()
        configure_json_logging(settings.log_level)
        scheduler = AccessLifecycleScheduler(settings)
        scheduler.start()
        app.state.scheduler = scheduler
        try:
            yield
        finally:
            scheduler.shutdown()

    return lifespan


def create_app(settings_provider=get_settings) -> FastAPI:
    """Application factory for production and test isolation."""
    application = FastAPI(
        title="M365 Access Lifecycle Orchestrator",
        description=(
            "IAM / SOAR service that automates Microsoft Entra ID / M365 access "
            "blocking and reactivation from MoviDesk HR tickets."
        ),
        version=__version__,
        lifespan=_create_lifespan(settings_provider),
    )

    def _get_settings() -> Settings:
        return settings_provider()

    def _verify_webhook_token(
        settings: Annotated[Settings, Depends(_get_settings)],
        x_webhook_token: Annotated[str | None, Header(alias="X-Webhook-Token")] = None,
    ) -> None:
        if not x_webhook_token or not hmac.compare_digest(
            x_webhook_token.encode("utf-8"),
            settings.movidesk_webhook_secret.encode("utf-8"),
        ):
            logger.warning("Rejected MoviDesk webhook due to invalid or missing X-Webhook-Token.")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing X-Webhook-Token header.",
            )

    @application.get("/", include_in_schema=False)
    async def root_redirect() -> RedirectResponse:
        """Redirect root URL to interactive Swagger documentation."""
        return RedirectResponse(url="/docs")

    @application.get("/health", tags=["Health"])
    async def health_check(settings: Annotated[Settings, Depends(_get_settings)]) -> dict:
        """Liveness and readiness probe endpoint."""
        scheduler: AccessLifecycleScheduler = application.state.scheduler
        return {
            "status": "ok",
            "service": settings.app_name,
            "version": __version__,
            "dry_run": settings.dry_run,
            "timezone": settings.timezone,
            "scheduled_jobs_count": len(scheduler.list_jobs()),
        }

    @application.get("/jobs", response_model=list[ScheduledJobInfo], tags=["Scheduler"])
    async def list_scheduled_jobs() -> list[ScheduledJobInfo]:
        """List all persisted access lifecycle jobs in SQLite."""
        scheduler: AccessLifecycleScheduler = application.state.scheduler
        return scheduler.list_jobs()

    @application.delete(
        "/jobs/{job_id}",
        tags=["Scheduler"],
        dependencies=[Depends(_verify_webhook_token)],
    )
    async def cancel_scheduled_job(job_id: str) -> dict:
        """Cancel a persisted access lifecycle job by ID (requires X-Webhook-Token)."""
        scheduler: AccessLifecycleScheduler = application.state.scheduler
        if not scheduler.cancel_job(job_id):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Scheduled job '{job_id}' not found.",
            )
        return {"status": "cancelled", "job_id": job_id}

    @application.post(
        "/webhooks/movidesk/access-schedule",
        response_model=WebhookResponse,
        tags=["Webhooks"],
        dependencies=[Depends(_verify_webhook_token)],
    )
    async def movidesk_access_schedule_webhook(
        payload: MoviDeskWebhookPayload,
        settings: Annotated[Settings, Depends(_get_settings)],
    ) -> WebhookResponse:
        """
        Receive MoviDesk ticket webhook, validate scope, and execute or schedule
        M365 account block/unblock jobs.
        """
        # 1. Scope filter: category + subcatalog/activity
        category = (payload.category or "").strip()
        target_category = settings.movidesk_target_category.strip().lower()
        target_subcatalog = settings.movidesk_target_subcatalog.strip().lower()

        category_matches = target_category in category.lower()
        subcatalog_matches = any(
            target_subcatalog in candidate.lower()
            for candidate in payload.get_subcatalog_candidates()
        )

        if not (category_matches and subcatalog_matches):
            logger.info(
                "Ignoring ticket #%s (out of scope: category=%r, subcatalogs=%r)",
                payload.id,
                payload.category,
                payload.get_subcatalog_candidates(),
            )
            return WebhookResponse(
                status="ignored",
                message="Ticket is outside configured category/subcatalog scope.",
                ticket_id=payload.id,
                dry_run=settings.dry_run,
            )

        # 2. Extract required and optional custom fields
        target_upn = payload.extract_custom_field(settings.movidesk_field_email)
        raw_start_date = payload.extract_custom_field(settings.movidesk_field_start_date)
        raw_end_date = payload.extract_custom_field(settings.movidesk_field_end_date)

        if not target_upn:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Missing required custom field: '{settings.movidesk_field_email}'.",
            )
        if not raw_start_date:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Missing required custom field: '{settings.movidesk_field_start_date}'.",
            )

        target_upn = target_upn.strip().lower()

        # 3. Parse dates with America/Sao_Paulo timezone
        try:
            start_at = parse_movidesk_datetime(
                raw_start_date,
                default_time_hhmm=settings.default_block_time,
                tz=settings.tzinfo,
            )
            end_at = (
                parse_movidesk_datetime(
                    raw_end_date,
                    default_time_hhmm=settings.default_unblock_time,
                    tz=settings.tzinfo,
                )
                if raw_end_date
                else None
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

        if end_at is not None and end_at <= start_at:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="End date must be strictly after start date.",
            )

        scheduler: AccessLifecycleScheduler = application.state.scheduler
        movidesk = MoviDeskClient(settings)
        teams = TeamsClient(settings)

        now = datetime.now(settings.tzinfo)
        immediate_threshold = now + timedelta(minutes=settings.immediate_execution_margin_minutes)

        # 4. Execute immediately or schedule block
        if start_at <= immediate_threshold:
            block_mode = "immediate"
            block_result = await execute_block_job(
                ticket_id=payload.id,
                target_upn=target_upn,
                settings=settings,
            )
            if block_result.aborted:
                return WebhookResponse(
                    status="aborted",
                    message=block_result.message,
                    ticket_id=payload.id,
                    target_upn=target_upn,
                    block_mode="aborted_anti_lockout",
                    block_scheduled_for=start_at.isoformat(),
                    unblock_scheduled_for=None,
                    dry_run=settings.dry_run,
                )
        else:
            block_mode = "scheduled"
            scheduler.schedule_block(payload.id, target_upn, start_at)

        # 5. Schedule unblock if end_at is provided; otherwise warn about manual reactivation
        unblock_iso: str | None = None
        if end_at is not None:
            scheduler.schedule_unblock(payload.id, target_upn, end_at)
            unblock_iso = end_at.isoformat()

        # 6. Send scheduling audit notifications (Teams + MoviDesk)
        prefix = "[DRY-RUN] " if settings.dry_run else ""
        if end_at is None:
            unblock_text = "Pendente de solicitação manual (Data de Fim não informada)."
            severity = "warning"
        else:
            unblock_text = end_at.strftime("%d/%m/%Y %H:%M %Z")
            severity = "info"

        if block_mode == "scheduled" or end_at is None:
            block_text = (
                "Executado imediatamente"
                if block_mode == "immediate"
                else start_at.strftime("%d/%m/%Y %H:%M %Z")
            )
            await teams.send_notification(
                title=f"📅 {prefix}Ciclo de Acesso M365 Orquestrado",
                summary=(
                    f"Ticket #{payload.id} processado para `{target_upn}`. "
                    + (
                        "Atenção: desbloqueio pendente de solicitação manual."
                        if end_at is None
                        else "Bloqueio e reativação configurados com sucesso."
                    )
                ),
                facts={
                    "Ticket MoviDesk": f"#{payload.id}",
                    "UPN Alvo": target_upn,
                    "Bloqueio": block_text,
                    "Reativação": unblock_text,
                    "Modo Dry-Run": str(settings.dry_run),
                },
                severity=severity,
            )
            await movidesk.add_internal_note(
                ticket_id=payload.id,
                note=(
                    f"[SECOPS-ORCHESTRATOR] {prefix}Orquestração registrada para '{target_upn}'. "
                    f"Bloqueio: {block_text}. Reativação: {unblock_text}"
                ),
            )

        return WebhookResponse(
            status="processed",
            message=(
                "Access block processed; unblock pending manual request."
                if end_at is None
                else "Access block and unblock lifecycle processed."
            ),
            ticket_id=payload.id,
            target_upn=target_upn,
            block_mode=block_mode,
            block_scheduled_for=start_at.isoformat(),
            unblock_scheduled_for=unblock_iso,
            dry_run=settings.dry_run,
        )

    return application


app = create_app()

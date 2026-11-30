"""Persistent APScheduler wrapper backed by SQLAlchemyJobStore (SQLite)."""

import logging
from datetime import datetime
from pathlib import Path

from apscheduler.jobstores.sqlalchemy import SQLAlchemyJobStore
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.date import DateTrigger

from app.config import Settings, get_settings
from app.graph_client import GraphClient
from app.movidesk_client import MoviDeskClient
from app.schemas import GraphActionResult, ScheduledJobInfo
from app.teams_client import TeamsClient

logger = logging.getLogger(__name__)


async def execute_block_job(
    ticket_id: int,
    target_upn: str,
    *,
    settings: Settings | None = None,
    graph_client: GraphClient | None = None,
    movidesk_client: MoviDeskClient | None = None,
    teams_client: TeamsClient | None = None,
) -> GraphActionResult:
    """
    Execute the M365 account block workflow with anti-lockout guardrails.

    Defined at module level so APScheduler can serialize/deserialize it in SQLite.
    """
    cfg = settings or get_settings()
    graph = graph_client or GraphClient(cfg)
    movidesk = movidesk_client or MoviDeskClient(cfg)
    teams = teams_client or TeamsClient(cfg)

    logger.info("Executing block job for UPN=%s (ticket #%s)", target_upn, ticket_id)
    result = await graph.disable_user_and_revoke_sessions(target_upn)

    if result.aborted:
        roles_str = ", ".join(result.active_roles) if result.active_roles else "PROTECTED_UPNS"
        teams_summary = (
            f"BLOQUEIO AUTOMÁTICO ABORTADO (Anti-Lockout): A conta `{target_upn}` possui "
            f"privilégios administrativos ou está protegida ({roles_str}). "
            "Aprovação manual de 2º nível obrigatória."
        )
        await teams.send_notification(
            title="🚨 Alerta Crítico: Bloqueio de Conta Privilegiada Abortado",
            summary=teams_summary,
            facts={
                "Ticket MoviDesk": f"#{ticket_id}",
                "UPN Alvo": target_upn,
                "Motivo": result.message,
                "Ação Necessária": "Revisão e aprovação manual de 2º nível (SecOps/Infra)",
                "Modo Dry-Run": str(cfg.dry_run),
            },
            severity="high",
        )
        await movidesk.add_internal_note(
            ticket_id=ticket_id,
            note=(
                f"[SECOPS-ORCHESTRATOR] BLOQUEIO AUTOMÁTICO ABORTADO para '{target_upn}'. "
                f"Motivo: {result.message}. "
                "Ação requer aprovação manual de 2º nível pela equipe de Infraestrutura/SecOps."
            ),
        )
        return result

    prefix = "[DRY-RUN] " if result.dry_run else ""
    await teams.send_notification(
        title=f"🔒 {prefix}Acesso M365 Bloqueado",
        summary=(
            f"A conta `{target_upn}` foi desativada (`accountEnabled=false`) e todas as "
            "sessões ativas foram revogadas (`revokeSignInSessions`)."
        ),
        facts={
            "Ticket MoviDesk": f"#{ticket_id}",
            "UPN Alvo": target_upn,
            "Sessões Revogadas": "Sim" if result.sessions_revoked else "Não",
            "Modo Dry-Run": str(result.dry_run),
        },
        severity="warning",
    )
    await movidesk.add_internal_note(
        ticket_id=ticket_id,
        note=(
            f"[SECOPS-ORCHESTRATOR] {prefix}Conta '{target_upn}' bloqueada no Microsoft Entra ID "
            f"(accountEnabled=false) e sessões ativas revogadas imediatamente."
        ),
    )
    return result


async def execute_unblock_job(
    ticket_id: int,
    target_upn: str,
    *,
    settings: Settings | None = None,
    graph_client: GraphClient | None = None,
    movidesk_client: MoviDeskClient | None = None,
    teams_client: TeamsClient | None = None,
) -> GraphActionResult:
    """
    Execute the M365 account reactivation workflow.

    Defined at module level so APScheduler can serialize/deserialize it in SQLite.
    """
    cfg = settings or get_settings()
    graph = graph_client or GraphClient(cfg)
    movidesk = movidesk_client or MoviDeskClient(cfg)
    teams = teams_client or TeamsClient(cfg)

    logger.info("Executing unblock job for UPN=%s (ticket #%s)", target_upn, ticket_id)
    result = await graph.enable_user(target_upn)

    prefix = "[DRY-RUN] " if result.dry_run else ""
    await teams.send_notification(
        title=f"🔓 {prefix}Acesso M365 Reativado",
        summary=f"A conta `{target_upn}` foi reativada automaticamente (`accountEnabled=true`).",
        facts={
            "Ticket MoviDesk": f"#{ticket_id}",
            "UPN Alvo": target_upn,
            "Modo Dry-Run": str(result.dry_run),
        },
        severity="success",
    )
    await movidesk.add_internal_note(
        ticket_id=ticket_id,
        note=(
            f"[SECOPS-ORCHESTRATOR] {prefix}Conta '{target_upn}' reativada no Microsoft Entra ID "
            "(accountEnabled=true) conforme término do período agendado."
        ),
    )
    return result


def _ensure_sqlite_directory(database_url: str) -> None:
    """Create parent directory for file-based SQLite URLs if it does not exist."""
    prefix = "sqlite:///"
    if database_url.startswith(prefix):
        db_path_str = database_url[len(prefix) :]
        if db_path_str and db_path_str != ":memory:":
            Path(db_path_str).parent.mkdir(parents=True, exist_ok=True)


class AccessLifecycleScheduler:
    """Manages persistent APScheduler jobs for M365 access block and unblock actions."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        _ensure_sqlite_directory(settings.database_url)
        jobstores = {"default": SQLAlchemyJobStore(url=settings.database_url)}
        self._scheduler = AsyncIOScheduler(
            jobstores=jobstores,
            timezone=settings.tzinfo,
            job_defaults={
                "coalesce": True,
                "max_instances": 1,
                "misfire_grace_time": 300,
            },
        )

    def start(self) -> None:
        """Start the underlying AsyncIOScheduler if not already running."""
        if not self._scheduler.running:
            self._scheduler.start()
            logger.info("AccessLifecycleScheduler started (db=%s).", self._settings.database_url)

    def shutdown(self) -> None:
        """Gracefully shut down the scheduler."""
        if self._scheduler.running:
            self._scheduler.shutdown(wait=False)
            logger.info("AccessLifecycleScheduler stopped.")

    def schedule_block(self, ticket_id: int, target_upn: str, run_at: datetime) -> str:
        """Persist a scheduled block job in SQLite."""
        job_id = f"block_{ticket_id}_{target_upn.lower()}"
        self._scheduler.add_job(
            execute_block_job,
            trigger=DateTrigger(run_date=run_at, timezone=self._settings.tzinfo),
            id=job_id,
            name=f"Block {target_upn} (Ticket #{ticket_id})",
            args=[ticket_id, target_upn.lower()],
            replace_existing=True,
        )
        logger.info("Scheduled block job %s for %s", job_id, run_at.isoformat())
        return job_id

    def schedule_unblock(self, ticket_id: int, target_upn: str, run_at: datetime) -> str:
        """Persist a scheduled unblock job in SQLite."""
        job_id = f"unblock_{ticket_id}_{target_upn.lower()}"
        self._scheduler.add_job(
            execute_unblock_job,
            trigger=DateTrigger(run_date=run_at, timezone=self._settings.tzinfo),
            id=job_id,
            name=f"Unblock {target_upn} (Ticket #{ticket_id})",
            args=[ticket_id, target_upn.lower()],
            replace_existing=True,
        )
        logger.info("Scheduled unblock job %s for %s", job_id, run_at.isoformat())
        return job_id

    def cancel_job(self, job_id: str) -> bool:
        """Remove a persisted job by ID. Returns True if removed, False if not found."""
        job = self._scheduler.get_job(job_id)
        if job is None:
            return False
        self._scheduler.remove_job(job_id)
        logger.info("Cancelled scheduled job %s", job_id)
        return True

    def list_jobs(self) -> list[ScheduledJobInfo]:
        """Return all currently persisted jobs from the job store."""
        jobs_info: list[ScheduledJobInfo] = []
        for job in self._scheduler.get_jobs():
            ticket_id = job.args[0] if len(job.args) > 0 else None
            target_upn = job.args[1] if len(job.args) > 1 else None
            action = "block" if job.id.startswith("block_") else "unblock" if job.id.startswith("unblock_") else None
            jobs_info.append(
                ScheduledJobInfo(
                    job_id=job.id,
                    name=job.name,
                    next_run_time=job.next_run_time.isoformat() if job.next_run_time else None,
                    ticket_id=ticket_id,
                    target_upn=target_upn,
                    action=action,
                )
            )
        return jobs_info

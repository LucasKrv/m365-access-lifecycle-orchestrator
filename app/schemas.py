"""Pydantic v2 schemas for MoviDesk webhooks, internal models, and date parsing."""

from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field


class MoviDeskCustomFieldValue(BaseModel):
    """Represents a custom field entry in a MoviDesk ticket webhook payload."""

    model_config = ConfigDict(extra="allow")

    customFieldId: int | str | None = None
    customFieldName: str | None = None
    name: str | None = None
    value: str | None = None
    items: list[dict[str, Any]] = Field(default_factory=list)

    def matches_identifier(self, target: str) -> bool:
        """Check if this custom field matches a configured field name or ID."""
        normalized_target = target.strip().lower()
        candidates = [
            str(self.customFieldId).strip().lower() if self.customFieldId is not None else "",
            (self.customFieldName or "").strip().lower(),
            (self.name or "").strip().lower(),
        ]
        return normalized_target in candidates

    def resolved_value(self) -> str | None:
        """Return the string value from `value` or the first item's `customFieldItem`."""
        if self.value is not None and str(self.value).strip():
            return str(self.value).strip()
        for item in self.items:
            item_val = item.get("customFieldItem") or item.get("value")
            if item_val is not None and str(item_val).strip():
                return str(item_val).strip()
        return None


class MoviDeskWebhookPayload(BaseModel):
    """Schema for incoming MoviDesk ticket webhook events."""

    model_config = ConfigDict(extra="allow")

    id: int = Field(..., description="MoviDesk ticket ID")
    subject: str | None = Field(default=None, description="Ticket subject")
    category: str | None = Field(default=None, description="Ticket category")
    serviceFirstLevel: str | None = Field(default=None)
    serviceSecondLevel: str | None = Field(default=None)
    serviceThirdLevel: str | None = Field(default=None)
    subcatalog: str | None = Field(default=None)
    activity: str | None = Field(default=None)
    status: str | None = Field(default=None)
    customFieldValues: list[MoviDeskCustomFieldValue] = Field(default_factory=list)

    def get_subcatalog_candidates(self) -> list[str]:
        """Collect all fields that may hold the subcatalog/activity name."""
        raw_values = [
            self.subcatalog,
            self.activity,
            self.serviceFirstLevel,
            self.serviceSecondLevel,
            self.serviceThirdLevel,
        ]
        return [v.strip() for v in raw_values if v and v.strip()]

    def extract_custom_field(self, identifier: str) -> str | None:
        """Extract a custom field value by its configured name or ID."""
        for field in self.customFieldValues:
            if field.matches_identifier(identifier):
                return field.resolved_value()
        return None


class AccessScheduleRequest(BaseModel):
    """Normalized internal model for scheduling an access block/unblock lifecycle."""

    ticket_id: int
    target_upn: str
    start_at: datetime
    end_at: datetime | None = None
    subject: str | None = None


class PrivilegedCheckResult(BaseModel):
    """Result of the anti-lockout privileged account verification."""

    upn: str
    is_privileged: bool
    reason: str | None = None
    active_roles: list[str] = Field(default_factory=list)


class GraphActionResult(BaseModel):
    """Result of a Microsoft Graph user lifecycle operation."""

    upn: str
    action: str
    success: bool
    aborted: bool = False
    dry_run: bool = False
    sessions_revoked: bool = False
    message: str
    active_roles: list[str] = Field(default_factory=list)


class ScheduledJobInfo(BaseModel):
    """Representation of a persisted APScheduler job."""

    job_id: str
    name: str
    next_run_time: str | None = None
    ticket_id: int | None = None
    target_upn: str | None = None
    action: str | None = None


class WebhookResponse(BaseModel):
    """Standard API response for the MoviDesk webhook endpoint."""

    status: str
    message: str
    ticket_id: int
    target_upn: str | None = None
    block_mode: str | None = None
    block_scheduled_for: str | None = None
    unblock_scheduled_for: str | None = None
    dry_run: bool = False


def parse_movidesk_datetime(
    raw_value: str,
    default_time_hhmm: str,
    tz: ZoneInfo,
) -> datetime:
    """
    Parse a date or datetime string from MoviDesk into a timezone-aware datetime.

    Supported formats:
    - ISO 8601 with or without timezone (e.g. '2026-12-01T09:30:00-03:00', '2026-12-01T09:30:00')
    - Brazilian datetime ('DD/MM/YYYY HH:MM' or 'DD/MM/YYYY HH:MM:SS')
    - ISO date only ('YYYY-MM-DD') -> applies `default_time_hhmm`
    - Brazilian date only ('DD/MM/YYYY') -> applies `default_time_hhmm`
    """
    cleaned = raw_value.strip()
    if not cleaned:
        raise ValueError("Date value cannot be empty.")

    default_hour, default_minute = (int(part) for part in default_time_hhmm.split(":"))

    # Date-only formats
    for date_fmt in ("%Y-%m-%d", "%d/%m/%Y"):
        try:
            parsed_date = datetime.strptime(cleaned, date_fmt)
            return parsed_date.replace(
                hour=default_hour,
                minute=default_minute,
                second=0,
                microsecond=0,
                tzinfo=tz,
            )
        except ValueError:
            continue

    # Explicit datetime formats
    for dt_fmt in ("%d/%m/%Y %H:%M", "%d/%m/%Y %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            parsed_dt = datetime.strptime(cleaned, dt_fmt)
            return parsed_dt.replace(tzinfo=tz)
        except ValueError:
            continue

    # ISO 8601 fallback (supports 'Z' and explicit offsets)
    iso_candidate = cleaned.replace("Z", "+00:00") if cleaned.endswith("Z") else cleaned
    try:
        parsed_iso = datetime.fromisoformat(iso_candidate)
        if parsed_iso.tzinfo is None:
            return parsed_iso.replace(tzinfo=tz)
        return parsed_iso.astimezone(tz)
    except ValueError as exc:
        raise ValueError(f"Unsupported date/datetime format: '{raw_value}'") from exc

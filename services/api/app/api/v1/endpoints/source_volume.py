"""`GET /usage/sources`: ingest volume per source, and this month's forecast.

The tenant comes from the credential, as on every usage route. No pricing:
see `app.services.source_volume`.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query
from pydantic import BaseModel

from app.api.v1.deps import AuthUser
from app.services.source_volume import FORECAST_METHOD, source_volume_report

router = APIRouter(prefix="/usage", tags=["usage"])


class SourceVolumeOut(BaseModel):
    source: str
    events: int
    bytes: int
    gigabytes: float
    share_of_bytes: float
    month_to_date_bytes: int
    forecast_month_bytes: int
    forecast_month_gigabytes: float


class SourceVolumeReportOut(BaseModel):
    measured: bool
    reason: str | None = None
    window_days: int
    month: str | None = None
    days_elapsed: int | None = None
    days_in_month: int | None = None
    total_bytes: int | None = None
    forecast_month_bytes: int | None = None
    forecast_method: str
    bytes_definition: str
    sources: list[SourceVolumeOut]


_BYTES_DEFINITION = (
    "Uncompressed size of what was stored per event (raw payload plus normalized OCSF JSON); not bytes on disk and not bytes on the wire."
)


@router.get("/sources", response_model=SourceVolumeReportOut, summary="Ingest volume per source, with this month's forecast")
async def get_source_volume(
    current_user: AuthUser,
    days: Annotated[int, Query(ge=1, le=186, description="Window for the per-source totals, in days.")] = 30,
) -> SourceVolumeReportOut:
    report = await source_volume_report(current_user.tenant_id, window_days=days)
    if report is None:
        return SourceVolumeReportOut(
            measured=False,
            reason="The event lake is not deployed or did not answer, so volume was not measured.",
            window_days=days,
            forecast_method=FORECAST_METHOD,
            bytes_definition=_BYTES_DEFINITION,
            sources=[],
        )
    return SourceVolumeReportOut(
        measured=True,
        window_days=report.window_days,
        month=report.month,
        days_elapsed=report.days_elapsed,
        days_in_month=report.days_in_month,
        total_bytes=report.total_bytes,
        forecast_month_bytes=report.forecast_month_bytes,
        forecast_method=FORECAST_METHOD,
        bytes_definition=_BYTES_DEFINITION,
        sources=[SourceVolumeOut(**s.as_dict()) for s in report.sources],
    )

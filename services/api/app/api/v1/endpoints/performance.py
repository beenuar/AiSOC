"""The scale report: how far each measured deployment went, on what machine, at what cost.

``GET /api/v1/performance/scale-report`` serves ``app/data/scale_report.json``,
which ``scripts/perf/build_scale_report.py`` builds from the committed results
under ``docs/perf/results`` and holds against them with ``--check``. Nothing
here measures anything: every figure names the run it came from, a figure no
run took reads ``measured: false`` with its reason and no value, and the report
carries the results' own not-a-service-level-objective label.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.v1.deps import CurrentUser, require_permission

router = APIRouter(prefix="/performance", tags=["performance"])

REPORT_PATH = Path(__file__).resolve().parents[3] / "data" / "scale_report.json"


@lru_cache(maxsize=1)
def load_scale_report() -> dict[str, Any]:
    return json.loads(REPORT_PATH.read_text())


@router.get("/scale-report", response_model=dict[str, Any])
async def get_scale_report(
    current_user: Annotated[CurrentUser, Depends(require_permission("settings:read"))],
) -> dict[str, Any]:
    """The dated scale report built from the committed performance results.

    Not a service-level objective. Figures no run measured, including the
    compute cost per GB and the reference-hardware run until one is
    committed, are reported as not measured with the reason.
    """
    del current_user
    try:
        return load_scale_report()
    except (OSError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The scale report is not bundled with this build.",
        ) from exc

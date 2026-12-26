"""FastAPI routes for the ShiatoAli SOC event and alert service."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from shadow313.v4.shiatoali.evidence_manifest import build_evidence_manifest
from shadow313.v4.shiatoali.forensic_report import (
    render_case_report_html,
    render_case_report_pdf,
)
from shadow313.v4.shiatoali.ml_anomaly import ShiatoAliAnomalyModel
from shadow313.v4.shiatoali.root_cause import analyze_case_root_cause
from shadow313.v4.shiatoali.service import EventInput, ShiatoAliStore


def _model_payload(model: BaseModel) -> dict[str, Any]:
    """Serialize request models across supported Pydantic major versions."""
    if hasattr(model, "model_dump"):
        return model.model_dump()
    return model.dict()


class CaseCreateRequest(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    description: str = Field(default="", max_length=10000)
    priority: str = "medium"
    alert_id: str | None = None

    model_config = ConfigDict(extra="forbid")


class CaseUpdateRequest(BaseModel):
    status: str | None = None
    assignee: str | None = Field(default=None, max_length=255)
    note: str | None = Field(default=None, max_length=5000)

    model_config = ConfigDict(extra="forbid")


class AnomalyAnalysisRequest(BaseModel):
    baseline_event_ids: list[str] = Field(min_length=30, max_length=5000)

    model_config = ConfigDict(extra="forbid")


class RootCauseReviewRequest(BaseModel):
    candidate_event_id: str = Field(min_length=1, max_length=100)
    decision: Literal[
        "accept_candidate",
        "reject_candidate",
        "request_more_evidence",
    ]
    rationale: str = Field(min_length=1, max_length=5000)

    model_config = ConfigDict(extra="forbid")


class EventRequest(BaseModel):
    source: str = Field(min_length=1, max_length=100)
    host: str = Field(min_length=1, max_length=255)
    event_type: str = Field(min_length=1, max_length=100)
    message: str = Field(min_length=1, max_length=20_000)
    severity: str = "low"
    username: str | None = Field(default=None, max_length=255)
    src_ip: str | None = Field(default=None, max_length=64)
    timestamp: str | None = None
    event_id: str | None = Field(default=None, max_length=100)
    raw: dict[str, Any] = Field(default_factory=dict)


def build_router(auth_dependency: Callable[..., Any]) -> APIRouter:
    router = APIRouter(
        prefix="/api/shiatoali",
        tags=["ShiatoAli SOC"],
        dependencies=[Depends(auth_dependency)],
    )
    store = ShiatoAliStore()

    @router.get("/health")
    async def health() -> dict[str, Any]:
        return await run_in_threadpool(store.health)

    @router.post("/events", status_code=202)
    async def ingest_event(request: EventRequest) -> dict[str, Any]:
        try:
            event = EventInput(**_model_payload(request))
            return await run_in_threadpool(store.ingest, event)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @router.get("/events")
    async def list_events(
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        items = await run_in_threadpool(
            store.list_events,
            limit=limit,
            offset=offset,
        )
        return {"items": items, "limit": limit, "offset": offset}

    @router.get("/alerts")
    async def list_alerts(
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        since: Annotated[datetime | None, Query()] = None,
        order: Annotated[str, Query()] = "desc",
    ) -> dict[str, Any]:
        if order not in {"asc", "desc"}:
            raise HTTPException(status_code=422, detail="order must be asc or desc")
        items = await run_in_threadpool(
            store.list_alerts,
            limit=limit,
            offset=offset,
            since=since,
            order=order,
        )
        return {
            "items": items,
            "limit": limit,
            "offset": offset,
            "since": since.isoformat() if since else None,
            "order": order,
        }

    @router.post("/cases", status_code=201)
    async def create_case(
        request: CaseCreateRequest,
        actor: str = Depends(auth_dependency),
    ) -> dict[str, Any]:
        try:
            payload = _model_payload(request)
            payload["created_by"] = actor
            return await run_in_threadpool(store.create_case, **payload)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @router.get("/cases")
    async def list_cases(
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        items = await run_in_threadpool(
            store.list_cases,
            limit=limit,
            offset=offset,
        )
        return {"items": items, "limit": limit, "offset": offset}

    @router.get("/cases/{case_id}")
    async def get_case(case_id: str) -> dict[str, Any]:
        case = await run_in_threadpool(store.get_case, case_id)
        if case is None:
            raise HTTPException(status_code=404, detail="case not found")
        return case

    @router.get("/cases/{case_id}/forensic-report")
    async def export_case_forensic_report(
        case_id: str,
        report_format: Literal["html", "pdf"] = Query(default="html", alias="format"),
        actor: str = Depends(auth_dependency),
    ) -> Response:
        case = await run_in_threadpool(store.get_case, case_id)
        if case is None:
            raise HTTPException(status_code=404, detail="case not found")
        telemetry = await run_in_threadpool(store.get_case_telemetry, case_id)
        if telemetry is None:
            raise HTTPException(status_code=404, detail="case telemetry not found")
        try:
            root_assessment = analyze_case_root_cause(
                telemetry["events"],
                telemetry["alerts"],
            )
            assessment = {
                "status": root_assessment.get("status"),
                "assessment": (
                    (
                    "Evidence ranking is a triage aid and does not establish "
                    "attribution or causation."
                )
                ),
                "candidates": [
                    (
                        f"Event {candidate.get('event_id')} "
                        f"(rank {candidate.get('rank')}, score {candidate.get('ranking_score')})"
                    )
                    for candidate in root_assessment.get("candidates", [])
                ],
                "limitations": root_assessment.get("limitations", []),
            }
            manifest = build_evidence_manifest(
                {"case_id": case_id},
                telemetry["events"],
                telemetry["alerts"],
            )
            html_document = render_case_report_html(case, manifest, assessment)
            if report_format == "pdf":
                try:
                    body = render_case_report_pdf(html_document)
                except RuntimeError as exc:
                    raise HTTPException(
                        status_code=503,
                        detail=(
                            "PDF export is unavailable; install the optional "
                            "WeasyPrint dependency"
                        ),
                    ) from exc
                media_type = "application/pdf"
            else:
                body = html_document.encode("utf-8")
                media_type = "text/html"
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail="forensic report could not be generated",
            ) from exc

        digest = hashlib.sha256(body).hexdigest()
        await run_in_threadpool(
            store.record_forensic_report_export,
            case_id,
            report_format,
            digest,
            actor,
        )
        return Response(
            content=body,
            media_type=media_type,
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "X-Shadow313-Audit-Status": "recorded",
                "X-Shadow313-Report-SHA256": digest,
            },
        )

    @router.patch("/cases/{case_id}")
    async def update_case(
        case_id: str,
        request: CaseUpdateRequest,
        actor: str = Depends(auth_dependency),
    ) -> dict[str, Any]:
        try:
            payload = _model_payload(request)
            payload["actor"] = actor
            return await run_in_threadpool(store.update_case, case_id, **payload)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="case not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @router.post("/cases/{case_id}/ml-anomalies")
    async def analyze_case_anomalies(
        case_id: str,
        request: AnomalyAnalysisRequest,
        actor: str = Depends(auth_dependency),
    ) -> dict[str, Any]:
        telemetry = await run_in_threadpool(store.get_case_telemetry, case_id)
        if telemetry is None:
            raise HTTPException(status_code=404, detail="case not found")
        try:
            baseline_events = await run_in_threadpool(
                store.get_events_by_ids,
                request.baseline_event_ids,
            )
            if len(baseline_events) != len(request.baseline_event_ids):
                raise ValueError("one or more selected baseline events do not exist")
            model = ShiatoAliAnomalyModel()
            training = await run_in_threadpool(model.fit, baseline_events)
            scoring = await run_in_threadpool(model.score, telemetry["events"])
            return {
                "case_id": case_id,
                "trained_by": actor,
                "training": training,
                "analysis": scoring,
            }
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @router.get("/cases/{case_id}/root-cause")
    async def analyze_case(case_id: str) -> dict[str, Any]:
        telemetry = await run_in_threadpool(store.get_case_telemetry, case_id)
        if telemetry is None:
            raise HTTPException(status_code=404, detail="case not found")
        try:
            assessment = analyze_case_root_cause(
                telemetry["events"],
                telemetry["alerts"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "case_id": case_id,
            "assessment": assessment,
        }

    @router.post("/cases/{case_id}/root-cause/review")
    async def review_case_root_cause(
        case_id: str,
        request: RootCauseReviewRequest,
        actor: str = Depends(auth_dependency),
    ) -> dict[str, Any]:
        try:
            return await run_in_threadpool(
                store.record_root_cause_review,
                case_id=case_id,
                candidate_event_id=request.candidate_event_id,
                decision=request.decision,
                rationale=request.rationale,
                actor=actor,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="case not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    return router

"""The API and, where it's built, the page.

The alerts and the playbooks load at startup; the model is reached only when a triage,
a tool or a question runs, so the portal opens while a scaled-to-zero endpoint sleeps. The
endpoint's token stays on this server: the page calls /api, and this server calls the
endpoint.
"""

from __future__ import annotations

import os

# Mellea logs every call at INFO. Errors are what an operator needs; alerts stay out of the log.
os.environ.setdefault("MELLEA_LOGS_LEVEL", "ERROR")

import asyncio  # noqa: E402
import json
import logging
import threading
import time
from collections import Counter
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError
from starlette.middleware.gzip import GZipMiddleware

from app import catalog, reference, soar, soc, triage, workflow
from app import corpus as corpus_module
from app.index import Retriever, open_retriever
from app.settings import Settings, get_settings
from app.switch import EndpointError, Switch, UnknownAdapterError

logger = logging.getLogger(__name__)

SettingsDep = Annotated[Settings, Depends(get_settings)]


def _require_model(settings: Settings) -> tuple[str, str, str, str]:
    if not settings.model_enabled:
        raise HTTPException(
            status_code=403,
            detail="No model is configured. Set ENDPOINT_URL and MODEL_REPO.",
        )
    return settings.endpoint_url, settings.model_name, settings.model_repo, settings.token


_switches: dict[tuple[str, str, str, str], Switch] = {}
_rag_models: dict[tuple[str, str, str, str], workflow.RagModel] = {}


def get_switch(settings: SettingsDep) -> Switch:
    """One client per configuration, so the contracts are read once. Swapped in tests."""
    key = _require_model(settings)
    if key not in _switches:
        _switches[key] = Switch(*key)
    return _switches[key]


def get_model(settings: SettingsDep) -> workflow.RagModel:
    """The playbook assistant's Mellea backend. Swapped in tests."""
    key = _require_model(settings)
    if key not in _rag_models:
        _rag_models[key] = workflow.RagModel(*key)
    return _rag_models[key]


SwitchDep = Annotated[Any, Depends(get_switch)]
ModelDep = Annotated[Any, Depends(get_model)]


def get_retriever(request: Request) -> Retriever:
    return request.app.state.retriever


RetrieverDep = Annotated[Retriever, Depends(get_retriever)]


def load_alerts(path: Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text())
    alerts = data["alerts"] if isinstance(data, dict) else data
    for a in alerts:
        if a.get("kind") not in triage.PIPELINES:
            raise ValueError(f"Alert {a.get('id')} has an unknown kind: {a.get('kind')}")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    alerts.sort(key=lambda a: (order.get(a.get("severity"), 4), a.get("time", "")), reverse=False)
    return {
        "organization": data.get("organization", "") if isinstance(data, dict) else "",
        "alerts": alerts,
    }


QUEUE_FIELDS = ("id", "kind", "title", "severity", "source", "rule", "time", "summary", "entity")

# The newest sample alert is this old whenever the queue is read, and the rest keep their gaps
# to it, so the queue looks like this morning's on any day it's shown.
NEWEST_AGE = timedelta(minutes=6)


def _when(stamp: str) -> datetime:
    return datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def fresh(alerts: list[dict], now: datetime | None = None) -> list[dict]:
    """The alerts with their times moved together so the newest is NEWEST_AGE ago."""
    stamped = [a for a in alerts if a.get("time")]
    if not stamped:
        return alerts
    newest = max(_when(a["time"]) for a in stamped)
    shift = (now or datetime.now(UTC)) - NEWEST_AGE - newest
    return [
        {**a, "time": (_when(a["time"]) + shift).isoformat().replace("+00:00", "Z")}
        if a.get("time")
        else a
        for a in alerts
    ]


def playbook_meta(p: corpus_module.Playbook, sections: list[str]) -> dict[str, Any]:
    return {
        "id": p.id,
        "title": p.title,
        "agent": p.agent,
        "confidence": p.confidence,
        "updated": p.updated,
        "version": p.version,
        "sources": p.sources,
        "claims": p.claims,
        "single_source_claims": p.single_source_claims,
        "sections": sections,
        "custom": p.folder.startswith("custom"),
    }


# ── The workbench: one adapter (or a pair) on input the analyst pastes ──


class InjectionIn(BaseModel):
    request: str = Field(min_length=1, max_length=2000)
    tool: str = Field(default="tool", min_length=1, max_length=100)
    output: str = Field(min_length=1, max_length=12000)


class CommandsIn(BaseModel):
    commands: list[Annotated[str, Field(min_length=1, max_length=4000)]] = Field(
        min_length=1, max_length=20
    )


class TextIn(BaseModel):
    text: str = Field(min_length=1, max_length=12000)


class GuardianIn(BaseModel):
    text: str = Field(min_length=1, max_length=12000)
    criteria: str = Field(default=soc.PHISHING, min_length=1, max_length=2000)


class DecideIn(BaseModel):
    state: str = Field(min_length=1, max_length=12000)
    question: str = Field(min_length=1, max_length=1000)
    options: list[Annotated[str, Field(min_length=1, max_length=300)]] = Field(
        min_length=2, max_length=10
    )


class PolicyIn(BaseModel):
    scenario: str = Field(min_length=1, max_length=6000)
    policy: str = Field(default=triage.DEFAULT_POLICY, min_length=1, max_length=4000)


class NoteIn(BaseModel):
    prompt: str = Field(min_length=1, max_length=4000)
    response: str = Field(min_length=1, max_length=6000)
    requirement: str = Field(default=soc.NOTE_REQUIREMENT, min_length=1, max_length=2000)
    context: str = Field(default="", max_length=12000)


async def _cve(sw: Switch, body: TextIn) -> dict:
    cvss, cwe = await asyncio.gather(
        soc.cvss_from_description(sw, body.text), soc.cwe_from_description(sw, body.text)
    )
    return {"cvss": cvss, "cwe": cwe}


async def _report(sw: Switch, body: TextIn) -> dict:
    techniques, sentences = await asyncio.gather(
        soc.report_techniques(sw, body.text), soc.report_sentences(sw, body.text)
    )
    return {"techniques": techniques, "sentences": sentences}


async def _note(sw: Switch, body: NoteIn) -> dict:
    turns = [
        {"role": "user", "content": body.prompt},
        {"role": "assistant", "content": body.response},
    ]
    docs = [{"doc_id": "context", "text": body.context}] if body.context.strip() else []
    req, facts = await asyncio.gather(
        soc.requirement_check(sw, turns, body.requirement), soc.factuality(sw, turns, docs)
    )
    return {"requirement": req, "factuality": facts}


TOOLS: dict[str, tuple[type[BaseModel], Any]] = {
    "injection": (
        InjectionIn,
        lambda sw, b: soc.tool_output_injection(sw, b.request, b.tool, b.output),
    ),
    "commands": (CommandsIn, lambda sw, b: soc.attack_from_commands(sw, b.commands)),
    "guardian": (
        GuardianIn,
        lambda sw, b: soc.guardian(sw, [{"role": "user", "content": b.text}], b.criteria),
    ),
    "conversation": (TextIn, lambda sw, b: soc.social_engineering(sw, b.text)),
    "cve": (TextIn, _cve),
    "report": (TextIn, _report),
    "span": (TextIn, lambda sw, b: soc.span_technique(sw, b.text)),
    "decide": (DecideIn, lambda sw, b: soc.decide(sw, b.state, b.question, b.options)),
    "policy": (PolicyIn, lambda sw, b: soc.policy_check(sw, b.scenario, b.policy)),
    "note": (NoteIn, _note),
}


def http_error(error: Exception) -> HTTPException:
    if isinstance(error, HTTPException):
        return error
    if isinstance(error, UnknownAdapterError):
        return HTTPException(404, detail=str(error))
    if isinstance(error, soc.AdapterReplyError):
        return HTTPException(502, detail=str(error))
    if isinstance(error, EndpointError):
        if error.status_code == 503:
            return HTTPException(503, detail="The endpoint is starting up. Try again in a minute.")
        return HTTPException(502, detail=triage.explain(error))
    if isinstance(error, TimeoutError):
        return HTTPException(504, detail="The endpoint took too long to answer.")
    if isinstance(error, ValueError):
        return HTTPException(422, detail=str(error))
    logger.exception("Tool failed", exc_info=error)
    return HTTPException(502, detail="The tool couldn't finish. Try again.")


def create_app(settings: Settings | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        s = settings or get_settings()
        app.state.queue = load_alerts(s.alerts_file)
        corpus = corpus_module.load(s.playbooks_dir, s.extra_playbooks_dir)
        retriever = open_retriever(corpus, s)
        app.state.corpus, app.state.retriever = corpus, retriever
        sections: dict[str, list[str]] = {}
        for passage in corpus.passages:
            names = sections.setdefault(passage.playbook.id, [])
            if passage.section not in names:
                names.append(passage.section)
        app.state.sections = sections
        logger.info(
            "%d alerts, %d playbooks, %d passages, retrieval: %s",
            len(app.state.queue["alerts"]),
            len(corpus.playbooks),
            len(corpus.passages),
            retriever.method,
        )
        if retriever.dense:
            threading.Thread(target=retriever.dense.warm, daemon=True).start()
        yield
        for sw in _switches.values():
            await sw.aclose()
        _switches.clear()

    app = FastAPI(title="Granite Switch SOC", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.add_middleware(GZipMiddleware, minimum_size=1000)
    soar.init(app)
    app.include_router(soar.router(get_switch))
    app.include_router(soar.page_router(get_switch))

    @app.get("/api/config")
    def config(request: Request, s: SettingsDep) -> dict[str, Any]:
        corpus = request.app.state.corpus
        sw = next(iter(_switches.values()), None)
        return {
            "model_enabled": s.model_enabled,
            "model_repo": s.model_repo if s.model_enabled else "",
            "adapters_served": sorted(sw.adapters) if sw else [],
            "triage": triage.summary(),
            # What the Investigate view (ported from granite-switch-for-security) reads.
            "rag_enabled": s.model_enabled,
            "adapters": sorted(workflow.REQUIRED | workflow.OPTIONAL),
            "steps": list(workflow.STEPS),
            "toggles": list(workflow.TOGGLES),
            "voice": {"enabled": False, "name": "", "sample_rate": 0},
            "hub_url": s.hub_url,
            "top_k": s.top_k,
            "retrieval": request.app.state.retriever.summary(),
            "corpus": {
                "playbooks": len(corpus.playbooks),
                "passages": len(corpus.passages),
                "agents": dict(Counter(p.agent for p in corpus.playbooks).most_common()),
                "confidence": dict(Counter(p.confidence for p in corpus.playbooks).most_common()),
                "custom": sum(p.folder.startswith("custom") for p in corpus.playbooks),
            },
            "organization": request.app.state.queue["organization"],
            "attack_version": reference.attack_version(),
            "github_url": s.github_url,
            "build_sha": s.build_sha,
        }

    @app.get("/api/health")
    def health(request: Request, s: SettingsDep) -> dict[str, Any]:
        sw = next(iter(_switches.values()), None)
        return {
            "status": "ok",
            "model_enabled": s.model_enabled,
            "adapters_registered": sorted(sw.adapters) if sw else [],
            "retrieval": request.app.state.retriever.summary(),
            "build_sha": s.build_sha,
        }

    @app.get("/api/adapters")
    async def adapters(s: SettingsDep) -> dict[str, Any]:
        """The catalog, each marked with whether the checkpoint has it. Reading the
        checkpoint's index needs only the Hub, not the endpoint."""
        served: set[str] | None = None
        error = ""
        if s.model_enabled:
            try:
                sw = get_switch(s)
                async with asyncio.timeout(30):
                    await sw.ready()
                served = sw.adapters
            except Exception as e:  # the catalog still shows without the Hub
                logger.warning("Couldn't read the checkpoint's adapters: %s", e)
                error = "Couldn't read the checkpoint's adapter index from the Hub."
        known = {a["name"] for a in catalog.ADAPTERS}
        items = [
            {**a, "served": None if served is None else a["name"] in served}
            for a in catalog.ADAPTERS
        ]
        extra = sorted((served or set()) - known)
        items += [
            {"name": n, "group": "other", "task": "", "used_in": [], "served": True} for n in extra
        ]
        return {
            "groups": catalog.GROUPS,
            "items": items,
            "model_repo": s.model_repo if s.model_enabled else "",
            "error": error,
        }

    @app.get("/api/alerts")
    def alerts(request: Request) -> dict[str, Any]:
        queue = request.app.state.queue
        return {
            "organization": queue["organization"],
            "items": [{k: a.get(k) for k in QUEUE_FIELDS} for a in fresh(queue["alerts"])],
        }

    @app.get("/api/alerts/{alert_id}")
    def alert(alert_id: str, request: Request) -> dict[str, Any]:
        for a in fresh(request.app.state.queue["alerts"]):
            if a["id"] == alert_id:
                return a
        raise HTTPException(status_code=404, detail="No such alert.")

    @app.post("/api/triage")
    async def run_triage(req: triage.TriageRequest, sw: SwitchDep):
        """One alert through its pipeline, as JSON lines: each step, then the result, with the
        response plan a SOAR playbook would get for it."""

        def run(emit):
            async def with_plan(event: dict) -> None:
                if event.get("type") == "result":
                    actions, reasons = soar.plan(req.alert, event)
                    event = {**event, "response": {"actions": actions, "reasons": reasons}}
                await emit(event)

            return triage.run(sw, req, with_plan)

        return workflow.ndjson(run, "Triage", triage.explain)

    @app.post("/api/attack/deep")
    async def deep_attack(body: CommandsIn, sw: SwitchDep):
        """mitre_attack_classification's reasoning as it writes it, then the technique."""

        async def run(emit) -> None:
            async def on_reasoning(delta: str) -> None:
                await emit({"type": "reasoning", "delta": delta})

            started = time.perf_counter()
            result = await soc.attack_from_commands(
                sw, body.commands, deep=True, on_reasoning=on_reasoning
            )
            await emit(
                {
                    "type": "result",
                    "output": result,
                    "duration_ms": round((time.perf_counter() - started) * 1000),
                }
            )

        return workflow.ndjson(run, "Deep ATT&CK analysis", triage.explain)

    @app.post("/api/tools/{name}")
    async def tool(name: str, sw: SwitchDep, payload: Annotated[dict, Body()]) -> dict[str, Any]:
        if name not in TOOLS:
            raise HTTPException(status_code=404, detail="No such tool.")
        model, fn = TOOLS[name]
        try:
            body = model.model_validate(payload)
        except ValidationError as error:
            raise HTTPException(
                status_code=422, detail=json.loads(error.json(include_url=False))
            ) from None
        started = time.perf_counter()
        try:
            async with asyncio.timeout(triage.STEP_SECONDS):
                output = await fn(sw, body)
        except Exception as error:
            raise http_error(error) from None
        return {"output": output, "duration_ms": round((time.perf_counter() - started) * 1000)}

    # ── The playbook assistant (the reference workflow) ──

    @app.post("/api/ask")
    async def ask(
        req: workflow.AskRequest, model: ModelDep, retriever: RetrieverDep, s: SettingsDep
    ):
        return workflow.ndjson(
            lambda emit: workflow.run_turn(model, retriever, req, emit, s.top_k), "The workflow"
        )

    @app.post("/api/followups")
    async def followups(
        req: workflow.FollowupRequest,
        model: ModelDep,
        retriever: RetrieverDep,
        request: Request,
        s: SettingsDep,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            async with asyncio.timeout(workflow.STEP_SECONDS):
                await model.ready()
                questions = await workflow.suggest_followups(
                    model, request.app.state.corpus, req, retriever, s.top_k
                )
        except Exception as error:
            logger.warning("Follow-ups failed: %s", workflow.explain(error))
            questions = []
        return {
            "questions": questions,
            "duration_ms": round((time.perf_counter() - started) * 1000),
        }

    @app.get("/api/playbooks")
    async def playbooks(
        request: Request,
        q: Annotated[str, Query(max_length=500)] = "",
        agent: str = "",
        confidence: str = "",
        limit: Annotated[int, Query(ge=1, le=1000)] = 1000,
    ) -> dict[str, Any]:
        corpus = request.app.state.corpus
        sections = request.app.state.sections
        chosen = [
            p
            for p in corpus.playbooks
            if (not agent or p.agent == agent) and (not confidence or p.confidence == confidence)
        ]
        if q.strip():
            allowed = {p.id for p in chosen}
            bm25 = request.app.state.retriever.bm25
            ranked = await asyncio.to_thread(bm25.search, q, 400)
            order: dict[str, float] = {}
            for i, score in ranked:
                pid = corpus.passages[i].playbook.id
                if pid in allowed and pid not in order:
                    order[pid] = score
            chosen = sorted((p for p in chosen if p.id in order), key=lambda p: -order[p.id])
        else:
            chosen = sorted(chosen, key=lambda p: (p.agent, p.title.lower()))
        return {
            "total": len(chosen),
            "items": [playbook_meta(p, sections.get(p.id, [])) for p in chosen[:limit]],
        }

    @app.get("/api/playbooks/{playbook_id:path}")
    def playbook(playbook_id: str, request: Request) -> dict[str, Any]:
        p = request.app.state.corpus.playbook(playbook_id)
        if p is None:
            raise HTTPException(status_code=404, detail="No such playbook.")
        return {
            **playbook_meta(p, request.app.state.sections.get(p.id, [])),
            "body": p.body,
            "urls": p.urls,
            "path": p.path,
        }

    s = settings or get_settings()
    static = Path(s.static_dir)
    if (static / "index.html").is_file():
        if (static / "assets").is_dir():
            app.mount("/assets", StaticFiles(directory=static / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str):
            if path.startswith("api/"):
                return JSONResponse({"detail": "Not Found"}, status_code=404)
            file = (static / path).resolve()
            if path and file.is_file() and static.resolve() in file.parents:
                return FileResponse(file)
            return FileResponse(static / "index.html", headers={"Cache-Control": "no-cache"})

    return app


app = create_app()

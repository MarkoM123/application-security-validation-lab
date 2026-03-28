"""FastAPI entrypoint with WAF-style middleware inspection."""

from __future__ import annotations

import time
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.config import settings
from app.routes import router
from waf.engine import WAFEngine


def _build_engine() -> WAFEngine:
    rules_dir = Path(__file__).resolve().parent.parent / "waf" / "rules"
    return WAFEngine(rules_dir=rules_dir)


app = FastAPI(title=settings.app_name, version=settings.app_version)
app.include_router(router)
app.state.waf_engine = _build_engine()
app.state.waf_mode = settings.normalized_waf_mode()


@app.middleware("http")
async def waf_middleware(request: Request, call_next):
    """Inspect requests and enforce allow/challenge/block behavior."""
    waf_mode = app.state.waf_mode
    if waf_mode == "off":
        return await call_next(request)

    body_bytes = await request.body()
    body_text = body_bytes.decode("utf-8", errors="replace") if body_bytes else ""
    evaluation = app.state.waf_engine.evaluate_request(
        {
            "id": f"http-{int(time.time() * 1000)}",
            "method": request.method,
            "path": request.url.path,
            "headers": dict(request.headers),
            "params": dict(request.query_params),
            "body": body_text or None,
            "client_ip": request.client.host if request.client else "unknown",
        }
    )
    request.state.waf_evaluation = evaluation

    # Re-inject request body so route handlers can still read it.
    async def receive():
        return {"type": "http.request", "body": body_bytes, "more_body": False}

    request._receive = receive  # type: ignore[attr-defined]
    action = evaluation["action"]

    if waf_mode == "enforce":
        if action == "BLOCK":
            return JSONResponse(
                status_code=403,
                content={
                    "detail": "Request blocked by validation layer",
                    "waf_action": action,
                    "waf_score": evaluation["score"],
                    "triggered_rules": [item["rule_id"] for item in evaluation["triggered_rules"]],
                },
            )
        if action == "CHALLENGE":
            return JSONResponse(
                status_code=429,
                content={
                    "detail": "Request challenged by validation layer",
                    "waf_action": action,
                    "waf_score": evaluation["score"],
                },
            )

    response = await call_next(request)
    response.headers["X-WAF-Action"] = action
    response.headers["X-WAF-Score"] = str(evaluation["score"])
    return response

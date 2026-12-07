"""TRUSTFENCE AI - Production REST API Service (Starlette + Uvicorn)."""

import hmac
import os
from typing import Optional

from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from security import (
    POLICY_PRESETS,
    SECURITY_RULES,
    get_analytics_summary,
    get_recent_logs,
    load_policy_config,
    resolve_effective_policy,
    save_policy_config,
    scan_batch,
    scan_prompt,
    scan_response,
)

API_KEY_ENV = "TRUSTFENCE_API_KEY"


def _authorize(request: Request) -> Optional[JSONResponse]:
    expected_key = os.getenv(API_KEY_ENV, "").strip()
    if not expected_key:
        return None
    provided = request.headers.get("X-API-Key", "")
    if not provided or not hmac.compare_digest(provided, expected_key):
        return JSONResponse({"error": "Unauthorized: invalid or missing X-API-Key"}, status_code=401)
    return None


async def health(request: Request) -> JSONResponse:
    return JSONResponse({
        "status": "ok",
        "service": "TRUSTFENCE AI",
        "rules_loaded": len(SECURITY_RULES),
        "auth_enabled": bool(os.getenv(API_KEY_ENV, "").strip()),
    })


async def api_scan_prompt(request: Request) -> JSONResponse:
    auth_err = _authorize(request)
    if auth_err:
        return auth_err
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON payload"}, status_code=400)

    if not isinstance(payload, dict) or "prompt" not in payload:
        return JSONResponse({"error": "Missing required field: 'prompt'"}, status_code=400)

    result = scan_prompt(
        prompt=payload.get("prompt", ""),
        policy=payload.get("policy"),
        redact_pii=payload.get("redact_pii"),
        log_event=bool(payload.get("log_event", True)),
        source="api",
    )
    return JSONResponse(result, status_code=200)


async def api_scan_response(request: Request) -> JSONResponse:
    auth_err = _authorize(request)
    if auth_err:
        return auth_err
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON payload"}, status_code=400)

    if not isinstance(payload, dict) or "response" not in payload:
        return JSONResponse({"error": "Missing required field: 'response'"}, status_code=400)

    result = scan_response(
        response_text=payload.get("response", ""),
        policy=payload.get("policy"),
        redact_pii=bool(payload.get("redact_pii", True)),
        log_event=bool(payload.get("log_event", True)),
        source="api",
    )
    return JSONResponse(result, status_code=200)


async def api_scan_batch(request: Request) -> JSONResponse:
    auth_err = _authorize(request)
    if auth_err:
        return auth_err
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON payload"}, status_code=400)

    prompts = payload.get("prompts") if isinstance(payload, dict) else None
    if not isinstance(prompts, list) or len(prompts) > 500:
        return JSONResponse({"error": "'prompts' must be a list of at most 500 items"}, status_code=400)

    results = scan_batch(
        prompts=prompts,
        policy=payload.get("policy"),
        redact_pii=payload.get("redact_pii"),
        log_event=bool(payload.get("log_event", True)),
        source="api_batch",
    )
    return JSONResponse({"count": len(results), "results": results}, status_code=200)


async def api_get_policy(request: Request) -> JSONResponse:
    auth_err = _authorize(request)
    if auth_err:
        return auth_err
    return JSONResponse({
        "config": load_policy_config(),
        "effective": resolve_effective_policy(),
        "presets": list(POLICY_PRESETS.keys()),
    })


async def api_update_policy(request: Request) -> JSONResponse:
    auth_err = _authorize(request)
    if auth_err:
        return auth_err
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"error": "Invalid JSON payload"}, status_code=400)

    if not isinstance(payload, dict):
        return JSONResponse({"error": "Policy payload must be a JSON object"}, status_code=400)

    current = load_policy_config()
    current.update(payload)
    saved = save_policy_config(current)
    return JSONResponse({"config": saved, "effective": resolve_effective_policy()})


async def api_audit_logs(request: Request) -> JSONResponse:
    auth_err = _authorize(request)
    if auth_err:
        return auth_err
    limit = int(request.query_params.get("limit", "100"))
    decision = request.query_params.get("decision")
    return JSONResponse({"logs": get_recent_logs(limit=limit, decision_filter=decision)})


async def api_audit_stats(request: Request) -> JSONResponse:
    auth_err = _authorize(request)
    if auth_err:
        return auth_err
    return JSONResponse(get_analytics_summary())


routes = [
    Route("/health", health, methods=["GET"]),
    Route("/v1/scan/prompt", api_scan_prompt, methods=["POST"]),
    Route("/v1/scan/response", api_scan_response, methods=["POST"]),
    Route("/v1/scan/batch", api_scan_batch, methods=["POST"]),
    Route("/v1/policy", api_get_policy, methods=["GET"]),
    Route("/v1/policy", api_update_policy, methods=["PUT"]),
    Route("/v1/audit/logs", api_audit_logs, methods=["GET"]),
    Route("/v1/audit/stats", api_audit_stats, methods=["GET"]),
]

app = Starlette(debug=False, routes=routes)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "PUT", "OPTIONS"],
    allow_headers=["*"],
)


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("TRUSTFENCE_HOST", "127.0.0.1")
    port = int(os.getenv("TRUSTFENCE_PORT", "8000"))
    uvicorn.run(app, host=host, port=port)

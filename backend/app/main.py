"""FastAPI application: middleware, error format and the built single-page interface."""

import logging
import time
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException

from . import __version__, logs
from .api import agents, intelligence, inventory, operations
from .api.deps import ApiError
from .config import ROOT, get_settings
from .models import new_id

log = logging.getLogger("kavachsetu.api")
MAX_BODY = 2_000_000
DIST = ROOT / "frontend" / "dist"
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

logs.configure(get_settings().log_level)
app = FastAPI(
    title="KavachSetu",
    version=__version__,
    docs_url=None,
    redoc_url=None,
    openapi_url=None if get_settings().hosted else "/api/openapi.json",
)


def error(request: Request, status: int, code: str, message: str) -> JSONResponse:
    body = {"code": code, "message": message, "correlation_id": request.state.correlation_id}
    return JSONResponse({"error": body}, status)


@app.middleware("http")
async def envelope(request: Request, call_next):
    request.state.correlation_id = f"corr_{new_id()[:16]}"
    started = time.perf_counter()
    length = request.headers.get("content-length", "0")
    if not length.isdigit() or int(length) > MAX_BODY:
        response: Response = error(request, 413, "BODY_TOO_LARGE", "The request body is larger than 2 MB")
    elif request.method in ("POST", "PUT", "PATCH") and "transfer-encoding" in request.headers:
        response = error(request, 411, "LENGTH_REQUIRED", "Send a Content-Length header")
    else:
        try:
            response = await call_next(request)
        except Exception:
            log.exception("unhandled error", extra={"correlation_id": request.state.correlation_id})
            response = error(request, 500, "INTERNAL_ERROR", "Something failed. Quote the correlation ID.")
    response.headers.update(SECURITY_HEADERS)
    if get_settings().hosted:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
        response.headers["X-Robots-Tag"] = "noindex"
    response.headers["X-Correlation-ID"] = request.state.correlation_id
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
        log.info(
            f"{request.method} {request.url.path}",
            extra={
                "correlation_id": request.state.correlation_id,
                "status": response.status_code,
                "duration_ms": round((time.perf_counter() - started) * 1000, 1),
            },
        )
    return response


@app.exception_handler(ApiError)
async def api_error(request: Request, exc: ApiError) -> JSONResponse:
    return error(request, exc.status, exc.code, exc.message)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    # Field names and rules only; submitted values are never echoed back.
    parts = [f"{'.'.join(str(p) for p in e['loc'] if p != 'body') or 'body'}: {e['msg']}" for e in exc.errors()[:5]]
    return error(request, 422, "VALIDATION_FAILED", "; ".join(parts))


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException) -> JSONResponse:
    return error(request, exc.status_code, "HTTP_ERROR", str(exc.detail))


@app.exception_handler(SQLAlchemyError)
async def database_error(request: Request, exc: SQLAlchemyError) -> JSONResponse:
    log.error(f"database error: {type(exc).__name__}", extra={"correlation_id": request.state.correlation_id})
    return error(request, 503, "DATABASE_UNAVAILABLE", "The database is unavailable. Try again shortly.")


app.include_router(operations.router)
app.include_router(inventory.router)
app.include_router(intelligence.router)
app.include_router(agents.router)


@app.get("/{path:path}", include_in_schema=False)
def interface(path: str) -> Response:
    if path.startswith("api/"):
        raise ApiError(404, "NOT_FOUND", "Unknown API route")
    index = DIST / "index.html"
    if not index.is_file():
        raise ApiError(404, "UI_NOT_BUILT", "Build the interface with: python scripts/kav.py build")
    candidate = (DIST / path).resolve()
    if path and candidate.is_relative_to(Path(DIST).resolve()) and candidate.is_file():
        return FileResponse(candidate)
    return FileResponse(index, headers={"Cache-Control": "no-cache"})

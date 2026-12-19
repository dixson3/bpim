import hmac
import json
import os
from contextlib import asynccontextmanager
from urllib.parse import urlsplit
from uuid import uuid4

import uvicorn
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from starlette.routing import Route

from bpim import BDP_REVISION
from bpim.store import ProvisioningFailure, RequestConflict, Store


def problem(status, code, title, retry="never"):
    return JSONResponse(
        {
            "type": f"tag:bdp.dev,2026:problem/{code}",
            "title": title,
            "status": status,
            "code": code,
            "retry": retry,
        },
        status_code=status,
        media_type="application/problem+json",
        headers={"Cache-Control": "no-store"},
    )


def missing():
    return problem(404, "resource-not-found", "Resource not found")


def accepts_json(header):
    preferences = {}
    for entry in header.split(","):
        media, *params = entry.strip().lower().split(";")
        quality = 1.0
        for param in params:
            if param.strip().startswith("q="):
                try:
                    quality = float(param.strip()[2:])
                except ValueError:
                    quality = 0.0
        preferences[media.strip()] = quality
    for media in ("application/json", "application/*", "*/*"):
        if media in preferences:
            return preferences[media] > 0
    return False


def make_app(store, credentials):
    if not credentials or any(
        not isinstance(p, str)
        or not p
        or not isinstance(t, str)
        or not t
        or not t.isascii()
        for p, t in credentials.items()
    ):
        raise ValueError("Configure nonempty principal names and ASCII bearer tokens")
    if len(set(credentials.values())) != len(credentials):
        raise ValueError("Each principal must have a distinct token")

    def authenticate(request):
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() == "bearer" and token.isascii():
            for principal, secret in credentials.items():
                if hmac.compare_digest(token, secret):
                    return principal
        return None

    async def create(request):
        principal = authenticate(request)
        if principal is None:
            return unauthorized()
        try:
            data = await request.json()
        except ValueError, UnicodeError:
            return problem(400, "malformed-request", "Expected JSON object")
        key = request.headers.get("Idempotency-Key")
        if (
            not key
            or len(key) > 200
            or not isinstance(data, dict)
            or set(data) != {"title"}
            or not isinstance(data["title"], str)
            or not data["title"].strip()
            or len(data["title"]) > 1000
            or "\x00" in data["title"]
        ):
            return problem(400, "invalid-parameter", "Expected request ID and title")
        try:
            result = await run_in_threadpool(
                store.create, principal, key, data["title"]
            )
        except RequestConflict:
            return JSONResponse({"code": "request-conflict"}, status_code=409)
        except ProvisioningFailure:
            return problem(
                503, "temporarily-unavailable", "Provisioning failed", "after-delay"
            )
        return JSONResponse(result)

    def unauthorized():
        response = problem(401, "unauthenticated", "Bearer credential required")
        response.headers["WWW-Authenticate"] = "Bearer"
        return response

    def list_cases(request):
        principal = authenticate(request)
        if principal is None:
            return unauthorized()
        return JSONResponse(store.list(principal))

    def open_case(request):
        principal = authenticate(request)
        if principal is None:
            return unauthorized()
        result = store.open(principal, request.path_params["case_id"])
        return JSONResponse(result) if result else missing()

    def show(request):
        principal = authenticate(request)
        if principal is None:
            return unauthorized()
        query = request.query_params
        if set(query) - {"revision", "include", "omit", "expand", "select"}:
            return problem(400, "malformed-request", "Unknown read parameter")
        if set(query) - {"revision"} or len(query.getlist("revision")) > 1:
            return problem(400, "invalid-parameter", "Unsupported read parameter")
        if not accepts_json(request.headers.get("Accept", "*/*")):
            return problem(406, "not-acceptable", "Only JSON is available")
        result = store.show(
            principal,
            request.path_params["scope_id"],
            request.path_params["resource_id"],
            query.get("revision"),
        )
        if result is None:
            return missing()
        rev = result["rev"]
        return JSONResponse(
            {
                "id": {"id": result["id"], "rev": rev},
                "type": result["type"],
                "body": result["body"],
            },
            headers={"ETag": f'"{rev}"', "Vary": "Accept, Authorization"},
        )

    @asynccontextmanager
    async def lifespan(app):
        await run_in_threadpool(store.initialize)
        yield

    app = Starlette(
        routes=[
            Route("/health", lambda request: JSONResponse({"ready": True})),
            Route("/bpim/v1/casefiles", create, methods=["POST"]),
            Route("/bpim/v1/casefiles", list_cases),
            Route("/bpim/v1/casefiles/{case_id}", open_case),
            Route("/scopes/{scope_id}/{resource_id:path}", show),
        ],
        lifespan=lifespan,
    )

    async def response_context(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        if request.url.path.startswith("/scopes/"):
            response.headers["BDP-Cause"] = request.headers.get("BDP-Cause") or str(
                uuid4()
            )
            response.headers["BDP-Revision"] = BDP_REVISION
        return response

    app.add_middleware(BaseHTTPMiddleware, dispatch=response_context)
    return app


def main():
    base = os.environ["BPIM_BASE_URL"]
    parsed = urlsplit(base)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or parsed.username
    ):
        raise ValueError("BPIM_BASE_URL must be an HTTP(S) origin")
    store = Store(os.environ["BPIM_DATABASE_URL"], base, os.getenv("BPIM_FAIL_REQUEST"))
    try:
        credentials = json.loads(os.environ["BPIM_CREDENTIALS"])
    except (KeyError, ValueError) as exc:
        raise SystemExit(
            "BPIM_CREDENTIALS must be a JSON principal-to-token object"
        ) from exc
    if not isinstance(credentials, dict):
        raise SystemExit("BPIM_CREDENTIALS must be a JSON principal-to-token object")
    app = make_app(store, credentials)
    uvicorn.run(
        app,
        host=os.getenv("BPIM_HOST", "127.0.0.1"),
        port=int(os.getenv("BPIM_PORT", "8000")),
    )

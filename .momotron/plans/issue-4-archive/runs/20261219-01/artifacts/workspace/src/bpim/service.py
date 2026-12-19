import hmac
import json
import os
import re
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
from bpim.definitions import FORMATS, MAX_BYTES, PROFILE, DefinitionError, text
from bpim.instances import TARGETS
from bpim.store import ProvisioningFailure, RequestConflict, Store
from bpim.workflow import WorkflowError, WorkflowStore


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


def text_value(value, maximum=200):
    return isinstance(value, str) and 0 < len(value) <= maximum and "\x00" not in value


def local_id(value):
    return (
        isinstance(value, str)
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", value) is not None
    )


def pin(value):
    return (
        isinstance(value, dict)
        and set(value) in ({"id", "rev"}, {"id", "rev", "scope"})
        and (local_id(value["id"]) or internal_id(value["id"]))
        and text_value(value["rev"])
        and ("scope" not in value or text_value(value["scope"], 2000))
    )


def pins(value):
    return isinstance(value, list) and all(pin(ref) for ref in value)


def duration(value):
    return type(value) is int and 1 <= value <= 3600


def acquisition_id(value):
    return (
        isinstance(value, str)
        and re.fullmatch(r"attempt/[a-f0-9-]{36}", value) is not None
    )


def internal_id(value):
    return isinstance(value, str) and (
        value == "workflow/active-plan"
        or re.fullmatch(r"(?:proposal|evidence|bound)/[a-f0-9-]{36}", value) is not None
        or re.fullmatch(r"definition/[A-Za-z][A-Za-z0-9_-]{0,63}", value) is not None
    )


def amendment(value):
    return value is None or (
        isinstance(value, dict)
        and set(value) == {"plan", "fix", "retest"}
        and pin(value["plan"])
        and local_id(value["fix"])
        and local_id(value["retest"])
    )


def submission(value):
    return (
        isinstance(value, dict)
        and set(value) == {"verdict", "commit", "evidence", "refs", "amendment"}
        and value["verdict"] in ("passed", "failed")
        and isinstance(value["commit"], str)
        and re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", value["commit"]) is not None
        and isinstance(value["evidence"], dict)
        and pins(value["refs"])
        and amendment(value["amendment"])
        and (value["amendment"] is None or value["verdict"] == "failed")
    )


def gate(value):
    return (
        isinstance(value, dict)
        and set(value) == {"required", "approvers"}
        and type(value["required"]) is bool
        and isinstance(value["approvers"], list)
        and all(text_value(name) for name in value["approvers"])
        and (not value["required"] or bool(value["approvers"]))
        and len(set(value["approvers"])) == len(value["approvers"])
    )


def gates(value):
    return (
        isinstance(value, dict)
        and bool(value)
        and all(local_id(name) and gate(policy) for name, policy in value.items())
    )


LEASE_FIELDS = {
    "occurrence_id": local_id,
    "attempt_id": acquisition_id,
    "token": text_value,
}
DEFINITION_FIELDS = {
    name: lambda value: isinstance(value, str)
    for name in ("name", "source_id", "format", "source")
}
WORKFLOW_FIELDS = {
    "close": {"scope_id": text_value, "decision": text_value},
    "activate": {
        "scope_id": text_value,
        "private_digest": lambda value: (
            isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None
        ),
    },
    "seal": {"scope_id": text_value},
    "tombstone": {"id": local_id, "expected_head": text_value},
    "register-blob": {
        "digest": text_value,
        "length": lambda value: type(value) is int and value >= 0,
        "base64": lambda value: isinstance(value, str),
    },
    "invoke-definition": {
        "definition": pin,
        "plan": pin,
        "target": lambda value: value in TARGETS,
        "bindings": lambda value: (
            isinstance(value, dict)
            and all(isinstance(item, str) for item in value.values())
        ),
    },
    "publish-definition": DEFINITION_FIELDS,
    "grant-worker": {"worker": text_value},
    "put-revision": {
        "id": local_id,
        "kind": lambda value: value in ("plan", "input", "guidance"),
        "body": lambda value: isinstance(value, dict),
    },
    "create-occurrence": {
        "id": local_id,
        "plan": pin,
        "inputs": pins,
        "guidance": pins,
    },
    "add-dependency": {"dependent": local_id, "prerequisite": local_id},
    "claim": {"occurrence": pin, "duration_seconds": duration},
    "heartbeat": {**LEASE_FIELDS, "duration_seconds": duration},
    "release": LEASE_FIELDS,
    "complete": {**LEASE_FIELDS, "submission": submission},
    "configure-policy": {
        "gates": gates,
        "plan_gate": local_id,
        "legacy_base": lambda value: value is None or pin(value),
    },
    "propose-plan": {"base": pin, "plan": pin},
    "decide-plan": {
        "base": pin,
        "proposal": pin,
        "decision": lambda value: value in ("approve", "reject"),
    },
}


async def bounded_request(request, field):
    # JSON escaping can expand each source or binding byte to six ASCII characters.
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 6 * MAX_BYTES + 8192:
            raise DefinitionError(field, "size-limit")
        body.extend(chunk)
    try:
        return json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise DefinitionError("arguments", "malformed-request") from exc


async def definition_request(request):
    data = await bounded_request(request, "source")
    if not isinstance(data, dict) or set(data) != {"generation", *DEFINITION_FIELDS}:
        raise DefinitionError("arguments", "invalid-arguments")
    if type(data["generation"]) is not int or data["generation"] <= 0:
        raise DefinitionError("generation", "expected-positive-integer")
    for field in DEFINITION_FIELDS:
        text(data[field], field)
    if len(data["source"].encode("utf-8")) > MAX_BYTES:
        raise DefinitionError("source", "size-limit")
    return data


def valid_json(value):
    # PostgreSQL JSONB requires finite JSON numbers and valid Unicode without NUL.
    if isinstance(value, str):
        return "\x00" not in value
    if isinstance(value, dict):
        return all(valid_json(key) and valid_json(item) for key, item in value.items())
    if isinstance(value, list):
        return all(valid_json(item) for item in value)
    return True


def workflow_problem(exc):
    if isinstance(exc, DefinitionError):
        response = problem(exc.status, exc.code, str(exc))
        return JSONResponse(
            {
                **json.loads(bytes(response.body)),
                "field": exc.field,
                "cause": exc.cause,
            },
            status_code=exc.status,
            media_type="application/problem+json",
        )
    if exc.status == 404:
        return missing()
    return problem(
        exc.status,
        exc.code,
        exc.code.replace("-", " "),
        "after-delay" if exc.status == 503 else "never",
    )


def make_app(store, credentials, humans=()):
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
    if not isinstance(humans, (list, tuple)) or any(
        not isinstance(name, str) or name not in credentials for name in humans
    ):
        raise ValueError("Configure BPIM_HUMANS as a list of authenticated principals")
    from bpim.archive import ArchiveProvider
    from bpim.retire import RetirementProvider

    workflow = WorkflowStore(store, credentials, humans)
    archives = ArchiveProvider(store, credentials, humans)
    retirement = RetirementProvider(store, credentials, humans)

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
        except WorkflowError as exc:
            return workflow_problem(exc)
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
        return JSONResponse(store.list(principal, principal in humans))

    def open_case(request):
        principal = authenticate(request)
        if principal is None:
            return unauthorized()
        result = store.open(
            principal, request.path_params["case_id"], principal in humans
        )
        return JSONResponse(result) if result else missing()

    def candidates(request):
        principal = authenticate(request)
        if principal is None:
            return unauthorized()
        return JSONResponse(workflow.candidates(principal))

    def ready(request):
        principal = authenticate(request)
        if principal is None:
            return unauthorized()
        try:
            return JSONResponse(
                workflow.ready(principal, request.path_params["case_id"])
            )
        except WorkflowError as exc:
            return workflow_problem(exc)

    def definition_profile(request):
        principal = authenticate(request)
        if principal is None:
            return unauthorized()
        case = store.open(
            principal, request.path_params["case_id"], principal in humans
        )
        if not case or case["state"] != "active":
            return missing()
        return JSONResponse(
            {
                "profile": PROFILE,
                "formats": FORMATS,
                "scope": case["address"],
                "operations": [
                    "validate",
                    "publish-definition",
                    "pinned-show",
                    "invoke-definition",
                ],
                "targets": TARGETS,
            }
        )

    async def validate(request):
        principal = authenticate(request)
        if principal is None:
            return unauthorized()
        try:
            data = await definition_request(request)
            generation = data.pop("generation")
            result = await run_in_threadpool(
                workflow.validate_definition,
                principal,
                request.path_params["case_id"],
                generation,
                data,
            )
        except (WorkflowError, DefinitionError) as exc:
            return workflow_problem(exc)
        except ValueError, UnicodeError, RecursionError:
            return problem(400, "malformed-request", "Expected valid JSON object")
        return JSONResponse(result)

    async def mutate(request):
        principal = authenticate(request)
        if principal is None:
            return unauthorized()
        operation = request.path_params["operation"]
        if operation not in WORKFLOW_FIELDS:
            return missing()
        fields = WORKFLOW_FIELDS[operation]
        key = request.headers.get("Idempotency-Key")
        try:
            if operation == "publish-definition":
                data = await definition_request(request)
            elif operation == "invoke-definition":
                data = await bounded_request(request, "bindings")
            elif operation == "register-blob":
                body = bytearray()
                async for chunk in request.stream():
                    if len(body) + len(chunk) > 6 * 1024 * 1024:
                        return problem(
                            413, "blob-size-limit", "Blob registration too large"
                        )
                    body.extend(chunk)
                data = json.loads(body)
            else:
                data = await request.json()
            json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
            if not valid_json(data):
                raise ValueError
        except DefinitionError as exc:
            return workflow_problem(exc)
        except ValueError, UnicodeError, RecursionError:
            return problem(400, "malformed-request", "Expected valid JSON object")
        if (
            not text_value(key)
            or not isinstance(data, dict)
            or set(data) != {"generation", *fields}
            or type(data["generation"]) is not int
            or data["generation"] <= 0
            or not all(check(data[name]) for name, check in fields.items())
            or (
                operation == "configure-policy"
                and data["plan_gate"] not in data["gates"]
            )
        ):
            return problem(400, "invalid-parameter", "Invalid workflow parameters")
        generation = data.pop("generation")
        try:
            result = await run_in_threadpool(
                workflow.workflow,
                principal,
                request.path_params["case_id"],
                generation,
                operation,
                key,
                data,
            )
        except (WorkflowError, DefinitionError) as exc:
            return workflow_problem(exc)
        return JSONResponse(result)

    async def archive_action(request):
        from bpim.archive_storage import digest_value

        principal = authenticate(request)
        if principal is None:
            return unauthorized()
        operation = request.path_params["operation"]
        if operation not in ("export", "status", "verify", "retire"):
            return missing()
        body = bytearray()
        try:
            async for chunk in request.stream():
                if len(body) + len(chunk) > 4096:
                    return problem(
                        413, "archive-request-size", "Archive request too large"
                    )
                body.extend(chunk)
            data = json.loads(body)
        except ValueError, UnicodeError, RecursionError:
            return problem(400, "malformed-request", "Expected valid JSON object")
        fields = {"scope_id", "generation", "cut"}
        digests = set()
        if operation in ("verify", "retire"):
            digests |= {"handle", "inspection_digest", "private_digest"}
        key = request.headers.get("Idempotency-Key")
        if operation == "retire":
            digests.add("locator")
            if not text_value(key):
                return problem(
                    400, "invalid-parameter", "Retirement requires an idempotency key"
                )
        fields |= digests
        if (
            not isinstance(data, dict)
            or set(data) != fields
            or not text_value(request.path_params["case_id"])
            or not text_value(data["scope_id"])
            or type(data["generation"]) is not int
            or not 0 < data["generation"] < 2**31
            or type(data["cut"]) is not int
            or not 0 < data["cut"] < 2**63
            or not all(digest_value(data[name]) for name in digests)
        ):
            return problem(400, "invalid-parameter", "Invalid archive parameters")
        try:
            if operation == "retire":
                result = await run_in_threadpool(
                    retirement.retire,
                    principal,
                    request.path_params["case_id"],
                    key,
                    data,
                )
            else:
                result = await run_in_threadpool(
                    archives.action,
                    principal,
                    request.path_params["case_id"],
                    operation,
                    data,
                )
        except WorkflowError as exc:
            return workflow_problem(exc)
        return JSONResponse(result)

    def restore_state(request):
        from bpim.restore import restore_status

        principal = authenticate(request)
        if principal is None:
            return unauthorized()
        try:
            result = restore_status(
                store, principal, request.path_params["case_id"], principal in humans
            )
        except WorkflowError as exc:
            return workflow_problem(exc)
        return JSONResponse(result)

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
            principal in humans,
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
        from bpim.restore import validate_runtime_configuration

        await run_in_threadpool(
            validate_runtime_configuration, store, credentials, humans
        )
        yield

    app = Starlette(
        routes=[
            Route("/health", lambda request: JSONResponse({"ready": True})),
            Route("/bpim/v1/casefiles", create, methods=["POST"]),
            Route("/bpim/v1/casefiles", list_cases),
            Route("/bpim/v1/casefiles/{case_id}", open_case),
            Route("/bpim/v1/candidates", candidates),
            Route("/bpim/v1/casefiles/{case_id}/ready", ready),
            Route(
                "/bpim/v1/casefiles/{case_id}/definitions/profile", definition_profile
            ),
            Route(
                "/bpim/v1/casefiles/{case_id}/definitions/validate",
                validate,
                methods=["POST"],
            ),
            Route(
                "/bpim/v1/casefiles/{case_id}/workflow/{operation}",
                mutate,
                methods=["POST"],
            ),
            Route(
                "/bpim/v1/casefiles/{case_id}/archive/{operation}",
                archive_action,
                methods=["POST"],
            ),
            Route("/bpim/v1/casefiles/{case_id}/restore", restore_state),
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
    store = Store(
        os.environ["BPIM_DATABASE_URL"],
        base,
        os.getenv("BPIM_FAIL_REQUEST"),
        os.getenv("BPIM_ARCHIVE_ROOT"),
        os.getenv("BPIM_ARCHIVE_KEY_FILE"),
    )
    try:
        credentials = json.loads(os.environ["BPIM_CREDENTIALS"])
    except (KeyError, ValueError) as exc:
        raise SystemExit(
            "BPIM_CREDENTIALS must be a JSON principal-to-token object"
        ) from exc
    if not isinstance(credentials, dict):
        raise SystemExit("BPIM_CREDENTIALS must be a JSON principal-to-token object")
    humans = json.loads(os.getenv("BPIM_HUMANS", "[]"))
    app = make_app(store, credentials, humans)
    uvicorn.run(
        app,
        host=os.getenv("BPIM_HOST", "127.0.0.1"),
        port=int(os.getenv("BPIM_PORT", "8000")),
        # Resource path segments may contain confidential caller-chosen IDs.
        # Default access logs would disclose these even on authorized reads.
        access_log=False,
    )

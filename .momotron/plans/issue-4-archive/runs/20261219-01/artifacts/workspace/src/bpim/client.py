from urllib.parse import quote, urljoin, urlsplit

import httpx

from bpim.definitions import PROFILE


class Client:
    def __init__(self, base_url, token):
        self.base_url = base_url.rstrip("/")
        self.http = httpx.Client(
            headers={"Authorization": f"Bearer {token}"}, timeout=10
        )

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.http.close()

    def request(self, method, url, **kwargs):
        response = self.http.request(method, url, **kwargs)
        response.raise_for_status()
        return response.json()

    def create(self, request_id, title):
        return self.request(
            "POST",
            f"{self.base_url}/bpim/v1/casefiles",
            headers={"Idempotency-Key": request_id},
            json={"title": title},
        )

    def list(self):
        return self.request("GET", f"{self.base_url}/bpim/v1/casefiles")

    def open(self, case_id):
        return self.request(
            "GET", f"{self.base_url}/bpim/v1/casefiles/{quote(case_id, safe='')}"
        )

    def candidates(self):
        return self.request("GET", f"{self.base_url}/bpim/v1/candidates")

    def ready(self, case):
        path = quote(case["id"], safe="")
        return self.request("GET", f"{self.base_url}/bpim/v1/casefiles/{path}/ready")

    def workflow(self, case, operation, request_id, /, **arguments):
        path = quote(case["id"], safe="")
        operation = quote(operation, safe="")
        return self.request(
            "POST",
            f"{self.base_url}/bpim/v1/casefiles/{path}/workflow/{operation}",
            headers={"Idempotency-Key": request_id},
            json={**arguments, "generation": case["generation"]},
        )

    def close_case(self, case, request_id, decision):
        return self.workflow(
            case,
            "close",
            request_id,
            scope_id=urlsplit(case["address"]).path.rstrip("/").rsplit("/", 1)[-1],
            decision=decision,
        )

    def seal_case(self, case, request_id):
        return self.workflow(
            case,
            "seal",
            request_id,
            scope_id=case.get("scope_id")
            or urlsplit(case["address"]).path.rstrip("/").rsplit("/", 1)[-1],
        )

    def restore_status(self, case_id):
        return self.request(
            "GET",
            f"{self.base_url}/bpim/v1/casefiles/{quote(case_id, safe='')}/restore",
        )

    def activate_restored(self, case, request_id, private_digest):
        scope_id = (
            case.get("scope_id")
            or urlsplit(case["address"]).path.rstrip("/").rsplit("/", 1)[-1]
        )
        return self.workflow(
            case,
            "activate",
            request_id,
            scope_id=scope_id,
            private_digest=private_digest,
        )

    def archive(self, sealed, operation, **arguments):
        path = quote(sealed["id"], safe="")
        headers = {}
        if operation == "retire":
            request_id = arguments.pop("request_id", None)
            if not isinstance(request_id, str) or not request_id:
                raise ValueError("Retirement requires an idempotency key")
            headers["Idempotency-Key"] = request_id
        operation = quote(operation, safe="")
        return self.request(
            "POST",
            f"{self.base_url}/bpim/v1/casefiles/{path}/archive/{operation}",
            headers=headers,
            json={
                "generation": sealed["generation"],
                "scope_id": sealed["scope_id"],
                "cut": sealed["cut"],
                **arguments,
            },
        )

    def export_archive(self, sealed):
        return self.archive(sealed, "export")

    def archive_status(self, sealed):
        return self.archive(sealed, "status")

    def verify_archive(self, sealed, catalog):
        return self.archive(
            sealed,
            "verify",
            handle=catalog["handle"],
            inspection_digest=catalog["inspection"]["digest"],
            private_digest=catalog["resumable"]["digest"],
        )

    def retire_case(self, sealed, catalog, request_id):
        return self.archive(
            sealed,
            "retire",
            request_id=request_id,
            handle=catalog["handle"],
            locator=catalog["locator"],
            inspection_digest=catalog["inspection"]["digest"],
            private_digest=catalog["resumable"]["digest"],
        )

    def definition_profile(self, case):
        path = quote(case["id"], safe="")
        capability = self.request(
            "GET", f"{self.base_url}/bpim/v1/casefiles/{path}/definitions/profile"
        )
        if (
            capability.get("profile") != PROFILE
            or capability.get("scope") != case["address"]
            or not {"validate", "publish-definition", "pinned-show"}.issubset(
                capability.get("operations", [])
            )
        ):
            raise ValueError("Unsupported definition capability")
        return capability

    def _definition_arguments(self, case, name, source_id, format, source):
        capability = self.definition_profile(case)
        if format not in capability.get("formats", []):
            raise ValueError("Unsupported definition format")
        return {
            "name": name,
            "source_id": source_id,
            "format": format,
            "source": source,
        }

    def validate_definition(self, case, name, source_id, format, source):
        arguments = self._definition_arguments(case, name, source_id, format, source)
        path = quote(case["id"], safe="")
        return self.request(
            "POST",
            f"{self.base_url}/bpim/v1/casefiles/{path}/definitions/validate",
            json={**arguments, "generation": case["generation"]},
        )

    def publish_definition(self, case, request_id, name, source_id, format, source):
        arguments = self._definition_arguments(case, name, source_id, format, source)
        return self.workflow(case, "publish-definition", request_id, **arguments)

    def invoke_definition(self, case, request_id, definition, plan, target, bindings):
        capability = self.definition_profile(case)
        if "invoke-definition" not in capability[
            "operations"
        ] or target not in capability.get("targets", []):
            raise ValueError("Unsupported invocation target")
        return self.workflow(
            case,
            "invoke-definition",
            request_id,
            definition=definition,
            plan=plan,
            target=target,
            bindings=bindings,
        )

    def get_definition(self, case, ref):
        if not ref.get("rev") or not ref.get("id", "").startswith("definition/"):
            raise ValueError("Definition revision pin required")
        result = self.show(case, ref)
        if (
            result.get("id") != {"id": ref["id"], "rev": ref["rev"]}
            or result.get("type") != "bpim/workflow-definition"
            or result.get("body", {}).get("profile") != PROFILE
        ):
            raise ValueError("Unexpected definition revision")
        return result

    def grant_worker(self, case, request_id, worker):
        return self.workflow(case, "grant-worker", request_id, worker=worker)

    def put_revision(self, case, request_id, resource_id, kind, body):
        return self.workflow(
            case, "put-revision", request_id, id=resource_id, kind=kind, body=body
        )

    def create_occurrence(self, case, request_id, resource_id, plan, inputs, guidance):
        return self.workflow(
            case,
            "create-occurrence",
            request_id,
            id=resource_id,
            plan=plan,
            inputs=inputs,
            guidance=guidance,
        )

    def add_dependency(self, case, request_id, dependent, prerequisite):
        return self.workflow(
            case,
            "add-dependency",
            request_id,
            dependent=dependent,
            prerequisite=prerequisite,
        )

    def claim(self, case, request_id, occurrence, duration_seconds):
        return self.workflow(
            case,
            "claim",
            request_id,
            occurrence=occurrence,
            duration_seconds=duration_seconds,
        )

    def heartbeat(self, case, request_id, occurrence_id, grant, duration_seconds):
        return self.workflow(
            case,
            "heartbeat",
            request_id,
            occurrence_id=occurrence_id,
            attempt_id=grant["attempt"]["id"],
            token=grant["token"],
            duration_seconds=duration_seconds,
        )

    def release(self, case, request_id, occurrence_id, grant):
        return self.workflow(
            case,
            "release",
            request_id,
            occurrence_id=occurrence_id,
            attempt_id=grant["attempt"]["id"],
            token=grant["token"],
        )

    def configure_policy(self, case, request_id, gates, plan_gate, legacy_base=None):
        return self.workflow(
            case,
            "configure-policy",
            request_id,
            gates=gates,
            plan_gate=plan_gate,
            legacy_base=legacy_base,
        )

    def propose_plan(self, case, request_id, base, plan):
        return self.workflow(case, "propose-plan", request_id, base=base, plan=plan)

    def decide_plan(self, case, request_id, proposal, base, decision):
        return self.workflow(
            case,
            "decide-plan",
            request_id,
            proposal=proposal,
            base=base,
            decision=decision,
        )

    def complete(self, case, request_id, occurrence_id, grant, submission):
        return self.workflow(
            case,
            "complete",
            request_id,
            occurrence_id=occurrence_id,
            attempt_id=grant["attempt"]["id"],
            token=grant["token"],
            submission=submission,
        )

    def show(self, case, ref):
        address = case["address"]
        # Resolve only local references and references qualified to this opened scope.
        if ref.get("scope") not in (None, address):
            raise ValueError("Reference outside the opened scope")
        base = urlsplit(self.base_url)
        scope = urlsplit(address)
        if (
            (scope.scheme, scope.netloc) != (base.scheme, base.netloc)
            or not scope.path.endswith("/")
            or scope.query
            or scope.fragment
        ):
            raise ValueError("Scope outside the configured service")
        segments = ref["id"].strip("/").split("/")
        if any(part in ("", ".", "..", "-") for part in segments):
            raise ValueError("Invalid resource ID")
        resource = "/".join(quote(part, safe="") for part in segments)
        params = {"revision": ref["rev"]} if "rev" in ref else {}
        return self.request("GET", urljoin(address, resource), params=params)

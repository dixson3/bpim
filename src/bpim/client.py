from urllib.parse import quote, urljoin, urlsplit

import httpx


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

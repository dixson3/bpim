"""Dispatch two bound invocations through the public service."""

import json
import os
from pathlib import Path
from uuid import uuid4

from bpim.client import Client


def main():
    source = (
        Path(__file__).resolve().parents[1] / "tests/fixtures/definitions/checks.toml"
    ).read_text()
    with Client(
        os.environ.get("BPIM_BASE_URL", "http://127.0.0.1:8000"),
        os.environ["BPIM_TOKEN"],
    ) as owner:
        case = owner.create(str(uuid4()), "Invocation example")
        definition = owner.publish_definition(
            case, "publish", "checks", "example", "beads-toml", source
        )
        plan = owner.put_revision(
            case, "plan", "plan", "plan", {"formula_pins": [definition]}
        )
        for target, repo in (("issue-graph", "frontend"), ("process", "backend")):
            result = owner.invoke_definition(
                case, target, definition, plan, target, {"repo": repo}
            )
            print(json.dumps({"case": case, "acknowledgment": result}, indent=2))


if __name__ == "__main__":
    main()

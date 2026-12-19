import argparse
import json
import os
import sys

import httpx

from bpim.client import Client


def main():
    parser = argparse.ArgumentParser(description="Manage Casefiles")
    parser.add_argument(
        "--url", default=os.getenv("BPIM_BASE_URL", "http://127.0.0.1:8000")
    )
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    create.add_argument("--request-id", required=True)
    create.add_argument("--title", required=True)
    commands.add_parser("list")
    open_case = commands.add_parser("open")
    open_case.add_argument("case_id")
    show = commands.add_parser("show")
    show.add_argument("case_id")
    show.add_argument("resource_id", default="casefile", nargs="?")
    show.add_argument("--scope")
    show.add_argument("--revision")
    args = parser.parse_args()
    token = os.getenv("BPIM_TOKEN")
    if not token:
        parser.error("Set BPIM_TOKEN")
    try:
        with Client(args.url, token) as client:
            if args.command == "create":
                result = client.create(args.request_id, args.title)
            elif args.command == "list":
                result = client.list()
            elif args.command == "open":
                result = client.open(args.case_id)
            else:
                ref = {"id": args.resource_id, "scope": args.scope}
                if args.revision is not None:
                    ref["rev"] = args.revision
                result = client.show(client.open(args.case_id), ref)
        print(json.dumps(result, indent=2))
    except httpx.HTTPStatusError as exc:
        print(exc.response.text, file=sys.stderr)
        sys.exit(1)
    except (ValueError, httpx.RequestError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)

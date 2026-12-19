import argparse
import json
import os
import sys

import httpx

from bpim.client import Client


def restore_operator(args):
    import psycopg

    from bpim.archive_storage import ArchiveError
    from bpim.restore import destination_id, restore_archive, verify_restored

    try:
        if args.command == "destination-id":
            return {
                "destination_id": destination_id(os.environ["BPIM_IMPORT_DATABASE_URL"])
            }
        identity = {
            "case_id": args.case_id,
            "scope_id": args.scope_id,
            "generation": args.generation,
            "cut": args.cut,
        }
        if args.command == "restore":
            return restore_archive(
                os.environ["BPIM_IMPORT_DATABASE_URL"],
                os.environ["BPIM_ARCHIVE_ROOT"],
                args.bundle,
                os.environ["BPIM_ARCHIVE_KEY_FILE"],
                args.destination_id,
                args.destination_origin,
                identity,
                args.inspection_digest,
                args.private_digest,
                json.loads(os.environ["BPIM_RESTORE_PRINCIPALS"]),
                os.getenv("BPIM_RESTORE_FAIL_STAGE"),
            )
        return verify_restored(
            os.environ["BPIM_VERIFIER_DATABASE_URL"],
            os.environ["BPIM_DESTINATION_VERIFIER_DATABASE_URL"],
            os.environ["BPIM_ARCHIVE_ROOT"],
            os.environ["BPIM_DESTINATION_ARCHIVE_ROOT"],
            os.environ["BPIM_ARCHIVE_KEY_FILE"],
            args.destination_id,
            identity,
            args.inspection_digest,
            args.private_digest,
        )
    except ArchiveError as exc:
        print(exc.code, file=sys.stderr)
        sys.exit(1)
    except KeyError, ValueError, psycopg.Error, OSError:
        print("restore-operator-unavailable", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Manage Casefiles")
    parser.add_argument(
        "--url", default=os.getenv("BPIM_BASE_URL", "http://127.0.0.1:8000")
    )
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    create.add_argument("--request-id", required=True)
    create.add_argument("--title", required=True)
    restored = commands.add_parser(
        "restore-status", help="Owner: inspect isolated restore provenance"
    )
    restored.add_argument("case_id")
    commands.add_parser("list")
    open_case = commands.add_parser("open")
    open_case.add_argument("case_id")
    show = commands.add_parser("show")
    show.add_argument("case_id")
    show.add_argument("resource_id", default="casefile", nargs="?")
    show.add_argument("--scope")
    show.add_argument("--revision")
    commands.add_parser("candidates")
    ready = commands.add_parser("ready")
    ready.add_argument("case_id")
    workflow = commands.add_parser("workflow", help="Run a keyed workflow operation")
    workflow.add_argument("case_id")
    workflow.add_argument(
        "operation",
        choices=[
            "grant-worker",
            "publish-definition",
            "invoke-definition",
            "put-revision",
            "create-occurrence",
            "add-dependency",
            "claim",
            "heartbeat",
            "release",
            "complete",
            "configure-policy",
            "propose-plan",
            "decide-plan",
            "close",
            "seal",
            "activate",
            "tombstone",
            "register-blob",
        ],
    )
    workflow.add_argument("--generation", required=True, type=int)
    workflow.add_argument("--request-id", required=True)
    workflow.add_argument(
        "--data-file",
        type=argparse.FileType("r"),
        default=sys.stdin,
        help="Operation arguments as JSON (default: standard input)",
    )
    archive = commands.add_parser("archive", help="Operate on a sealed cut")
    archive.add_argument("case_id")
    archive.add_argument("operation", choices=["export", "status", "verify", "retire"])
    archive.add_argument("--scope-id", required=True)
    archive.add_argument("--generation", type=int, required=True)
    archive.add_argument("--cut", type=int, required=True)
    archive.add_argument("--handle")
    archive.add_argument("--inspection-digest")
    archive.add_argument("--private-digest")
    archive.add_argument("--locator")
    archive.add_argument("--request-id")
    inspect = commands.add_parser(
        "inspect", help="Verify and inspect an offline inspection directory"
    )
    inspect.add_argument("directory")
    inspect.add_argument("--expected-digest")
    repair = commands.add_parser(
        "repair-blob", help="Storage operator: restore exact registered bytes"
    )
    repair.add_argument("case_id")
    repair.add_argument("--scope-id", required=True)
    repair.add_argument("--generation", required=True, type=int)
    repair.add_argument("--cut", type=int)
    repair.add_argument("--digest", required=True)
    repair.add_argument("--length", required=True, type=int)
    repair.add_argument("--backup", required=True)
    commands.add_parser(
        "destination-id", help="Read the explicitly selected isolated provider identity"
    )
    restore = commands.add_parser(
        "restore",
        help="Operator: import an authenticated pair into an isolated provider",
    )
    restore.add_argument("--bundle", required=True)
    restore.add_argument("--destination-origin", required=True)
    verify_restore = commands.add_parser(
        "verify-restore",
        help="Operator: compare isolated replay-only destination with source archive",
    )
    for command in (restore, verify_restore):
        command.add_argument("--destination-id", required=True)
        command.add_argument("--case-id", required=True)
        command.add_argument("--scope-id", required=True)
        command.add_argument("--generation", type=int, required=True)
        command.add_argument("--cut", type=int, required=True)
        command.add_argument("--inspection-digest", required=True)
        command.add_argument("--private-digest", required=True)
    args = parser.parse_args()
    if args.command in ("destination-id", "restore", "verify-restore"):
        print(json.dumps(restore_operator(args), indent=2))
        return
    if args.command == "inspect":
        from pathlib import Path

        from bpim.inspection import InspectionError, verify_inspection

        try:
            result = verify_inspection(Path(args.directory), args.expected_digest)
        except InspectionError as exc:
            print(exc.code, file=sys.stderr)
            sys.exit(1)
        print(json.dumps(result, indent=2))
        return
    if args.command == "repair-blob":
        import psycopg

        from bpim.archive_storage import ArchiveError, repair_registered_blob

        try:
            result = repair_registered_blob(
                os.environ["BPIM_STORAGE_DATABASE_URL"],
                os.environ["BPIM_ARCHIVE_ROOT"],
                args.case_id,
                args.scope_id,
                args.generation,
                args.cut,
                args.digest,
                args.length,
                args.backup,
            )
        except ArchiveError as exc:
            print(exc.code, file=sys.stderr)
            sys.exit(1)
        except KeyError, psycopg.Error, OSError:
            print("storage-operator-unavailable", file=sys.stderr)
            sys.exit(1)
        print(json.dumps(result, indent=2))
        return
    token = os.getenv("BPIM_TOKEN")
    if not token:
        parser.error("Set BPIM_TOKEN")
    try:
        with Client(args.url, token) as client:
            if args.command == "create":
                result = client.create(args.request_id, args.title)
            elif args.command == "list":
                result = client.list()
            elif args.command == "restore-status":
                result = client.restore_status(args.case_id)
            elif args.command == "open":
                result = client.open(args.case_id)
            elif args.command == "candidates":
                result = client.candidates()
            elif args.command == "ready":
                result = client.ready({"id": args.case_id})
            elif args.command == "archive":
                sealed = {
                    "id": args.case_id,
                    "scope_id": args.scope_id,
                    "generation": args.generation,
                    "cut": args.cut,
                }
                if args.operation in ("verify", "retire"):
                    if not all(
                        (args.handle, args.inspection_digest, args.private_digest)
                    ):
                        raise ValueError(
                            "Verification and retirement require handle and both digests"
                        )
                    arguments = {
                        "handle": args.handle,
                        "inspection_digest": args.inspection_digest,
                        "private_digest": args.private_digest,
                    }
                    if args.operation == "retire":
                        if not args.locator or not args.request_id:
                            raise ValueError(
                                "Retirement requires locator and request ID"
                            )
                        arguments.update(
                            locator=args.locator, request_id=args.request_id
                        )
                    result = client.archive(sealed, args.operation, **arguments)
                else:
                    result = client.archive(sealed, args.operation)
            elif args.command == "workflow":
                arguments = json.load(args.data_file)
                if not isinstance(arguments, dict) or "generation" in arguments:
                    raise ValueError(
                        "Expected JSON object with operation arguments; use --generation"
                    )
                result = client.workflow(
                    {"id": args.case_id, "generation": args.generation},
                    args.operation,
                    args.request_id,
                    **arguments,
                )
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

"""Reproducible sealed source fixture shared with isolated restore tests."""

import base64
import hashlib
from uuid import uuid4

from test_completion import REVIEW, configure, decide, propose, submission
from test_definitions import arguments
from test_integration import TOKENS
from test_workflow import expire

BINARY_EVIDENCE = b"\x00\xff\x07\x91\x00\x02"


def populate_archive(owner, worker, human, dsn):
    """Returns confidential source pins and acknowledgments in memory only."""
    case = owner.create("archive-A", "Archive source A")
    other = owner.create("archive-B", "Archive source B")
    for item in (case, other):
        owner.grant_worker(item, "worker", "bob")
    definition = owner.publish_definition(
        case, "publish-v1", **arguments("checks.toml", "beads-toml")
    )
    plan = owner.put_revision(
        case, "plan", "plan", "plan", {"formula_pins": [definition]}
    )
    active_base = configure(owner, case, "configure", {"review": REVIEW})["active"]
    proposal = propose(owner, case, "propose", active_base, plan)["proposal"]
    decision = decide(human, case, "decide", proposal, active_base)
    first = owner.invoke_definition(
        case, "invoke-one", definition, plan, "process", {"repo": "one"}
    )
    second = owner.invoke_definition(
        case, "invoke-two", definition, plan, "process", {"repo": "two"}
    )
    assert first["template"] == second["template"] and first["run"] != second["run"]
    digest = hashlib.sha256(BINARY_EVIDENCE).hexdigest()
    registration = {
        "digest": digest,
        "length": len(BINARY_EVIDENCE),
        "base64": base64.b64encode(BINARY_EVIDENCE).decode(),
    }
    attachment = owner.workflow(case, "register-blob", "register", **registration)
    lint = first["steps"]["lint"]["occurrence"]
    lint_grant = worker.claim(case, "lint-claim", lint, 3600)
    lint_submission = submission([first["steps"]["lint"]["input"]])
    lint_submission["evidence"]["inspection"] = {
        "data": {"passed": True},
        "blobs": [attachment],
    }
    lint_submission["evidence"]["secret"] = TOKENS["alice"]
    lint_ack = worker.complete(
        case, "lint-complete", lint["id"], lint_grant, lint_submission
    )
    newer_definition = owner.publish_definition(
        case,
        "publish-v2",
        **arguments("checks.toml", "beads-toml", source_id="second-edition"),
    )
    assert (
        newer_definition["id"] == definition["id"]
        and newer_definition["rev"] != definition["rev"]
    )

    confidential_id = "confidential-input-" + uuid4().hex
    withheld_bytes = (
        b"private attachment:"
        + confidential_id.encode()
        + b":"
        + lint_grant["token"].encode()
    )
    withheld_digest = hashlib.sha256(withheld_bytes).hexdigest()
    withheld = owner.workflow(
        case,
        "register-blob",
        "register-private",
        digest=withheld_digest,
        length=len(withheld_bytes),
        base64=base64.b64encode(withheld_bytes).decode(),
    )
    first_body = {
        "attachment": withheld,
        "secret": lint_grant["token"],
        "private-marker": confidential_id,
        "inspection": {"data": {"number": 1}, "blobs": []},
    }
    second_body = {
        "secret": TOKENS["bob"],
        "private-marker": confidential_id,
        "inspection": {"data": {"number": 2}, "blobs": []},
    }
    historical = owner.put_revision(
        case, "input-old", confidential_id, "input", first_body
    )
    held = owner.create_occurrence(case, "held", "held", plan, [historical], [])
    held_grant = worker.claim(case, "held-claim", held, 3600)
    current = owner.put_revision(
        case, "input-new", confidential_id, "input", second_body
    )
    disposable = owner.put_revision(
        case, "disposable", "disposable", "input", {"private": "discard"}
    )
    tombstone = owner.workflow(
        case,
        "tombstone",
        "tombstone",
        id=disposable["id"],
        expected_head=disposable["rev"],
    )
    replaced = owner.create_occurrence(case, "replaced", "replaced", plan, [], [])
    expired_grant = worker.claim(case, "expired-claim", replaced, 3600)
    expire(dsn, case, replaced["id"])
    replacement_grant = worker.claim(case, "replacement-claim", replaced, 3600)
    other_plan = owner.put_revision(
        other, "plan", "plan", "plan", {"private": "other-case-marker"}
    )
    other_blob = owner.workflow(other, "register-blob", "register", **registration)
    other_input = owner.put_revision(
        other,
        "input-old",
        confidential_id,
        "input",
        {"private": "other-case-marker", "attachment": other_blob},
    )
    other_task = owner.create_occurrence(
        other, "held", "held", other_plan, [other_input], []
    )
    return {
        "case": case,
        "other": other,
        "other_task": other_task,
        "other_input": other_input,
        "definition": definition,
        "newer_definition": newer_definition,
        "plan": plan,
        "active_base": active_base,
        "proposal": proposal,
        "decision": decision,
        "first": first,
        "second": second,
        "lint": lint,
        "lint_grant": lint_grant,
        "lint_submission": lint_submission,
        "lint_ack": lint_ack,
        "attachment": attachment,
        "registration": registration,
        "withheld_digest": withheld_digest,
        "withheld_bytes": withheld_bytes,
        "held": held,
        "held_grant": held_grant,
        "historical": historical,
        "current": current,
        "first_body": first_body,
        "second_body": second_body,
        "disposable": disposable,
        "tombstone": tombstone,
        "replaced": replaced,
        "expired_grant": expired_grant,
        "replacement_grant": replacement_grant,
    }

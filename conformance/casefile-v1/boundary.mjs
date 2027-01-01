// Independent native and documentation boundaries. No operation credit can
// flow from configuration, administrative preparation or archive inspection.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

const text = (file) => readFileSync(file, "utf8");
const fingerprint = (s) => createHash("sha256").update(s).digest("hex");
const pins = JSON.parse(text(new URL("./members.json", import.meta.url)));
const contract = text("docs/specs/casefile-v1.md");
const native = text("docs/native-casefile.md");
const review = text("conformance/CASEFILE-REVIEW.md");
const byName = new Map(pins.operations.map((x) => [x.name, x]));
const records = (fragment) =>
  fragment
    .split("\n")
    .filter((line) => line.startsWith("| ") && !line.startsWith("| ---"))
    .map((line) =>
      line
        .split("|")
        .slice(1, -1)
        .map((x) => x.trim()),
    );

const support = [
  [
    "bootstrap",
    "A1",
    "administrator",
    "provision database roles",
    "no installer authority",
    "registry",
  ],
  [
    "install",
    "A1",
    "installer",
    "apply database migration",
    "incompatible layout",
    "registry",
  ],
  [
    "installation-id",
    "A4",
    "importer",
    "read isolated destination identity",
    "destination mismatch",
    "install",
  ],
  [
    "import-case",
    "A4",
    "importer",
    "stage offline destination",
    "inconsistent package",
    "install",
  ],
  [
    "verify-restore",
    "A4",
    "verifier",
    "compare source and destination",
    "stale destination fence",
    "activate",
  ],
  [
    "inspect",
    "A4",
    "archive operator",
    "compare directory digest",
    "unexpected digest",
    "archive-retry",
  ],
  [
    "repair-blob",
    "A4",
    "archive operator",
    "repair named object with an audit record",
    "wrong cut or descriptor",
    "archive-retry",
  ],
];

export function boundaries() {
  const spellings = JSON.parse(
    text("src/casefile.rs").split('"code":{"enum":')[1].split("}")[0],
  );
  assert.equal(spellings.length, 44);
  assert.deepEqual([...new Set(spellings)].sort(), pins.refusals);
  // Static drift check only. The installed driver separately decodes the
  // archive and restore guard envelopes from real destination dispatches.
  const decoder = text("src/casefile_client.rs").split(
    'return Err(match outcome["error"]["code"].as_str() {',
  )[1];
  assert(decoder);
  const branches = decoder.split("_ => Error::Installation,")[0];
  for (const code of pins.refusals) {
    const arm =
      code === "request-conflict"
        ? "Error::Conflict"
        : `Error::Guard("${code}")`;
    const pattern = `Some("${code}") => ${arm},`;
    assert.equal(branches.split(pattern).length, 2, code);
  }
  const section = review.split("## Error lookup")[1].split("\n## ")[0];
  const tableCodes = [...section.matchAll(/`([a-z-]+)`/g)].map((m) => m[1]);
  assert.deepEqual(
    [...new Set(tableCodes.filter((x) => spellings.includes(x)))].sort(),
    pins.refusals,
  );
  const [required, optional] = contract
    .split("The required profile declarations are ")[1]
    .split(". The installed catalog")[0]
    .split(". The optional declarations are ");
  const words = (s) => [...s.matchAll(/`([^`]+)`/g)].map((x) => x[1]);
  assert.deepEqual(words(required), pins.required);
  assert.deepEqual(words(optional), pins.optional);
  assert(native.includes("## Operator field mapping"));
  const ops = records(native.split("## Operator field mapping")[1]).slice(1);
  assert.deepEqual(
    ops.flatMap((row) => row[0].split(", ")),
    support.map((row) => row[0]),
  );
  const routes = records(
    native
      .split("## Native workflow inventory and installed profiles")[1]
      .split("\n## ")[0],
  ).slice(1);
  const mappings = routes.flatMap(([source, , target]) => {
    const names =
      source.startsWith("GET ") || source.startsWith("POST ")
        ? [words(target)[0]]
        : source.split(", ");
    return names.map((operation) => {
      assert(byName.has(operation));
      return { source, operation };
    });
  });
  assert.equal(mappings.length, new Set(mappings.map((x) => x.operation)).size);
  const ordinary = records(
    native.split("## Installed operations")[1].split("\n## ")[0],
  ).slice(1);
  for (const [, member] of ordinary)
    assert(byName.has(member) || member === "Outside Casefile");
  assert.equal(ordinary.filter((x) => x[1] === "Outside Casefile").length, 1);
  return {
    revisions: {
      native: fingerprint(native),
      spec: fingerprint(contract),
      review: fingerprint(review),
    },
    mappings,
    operators: support.map(
      ([command, criterion, actor, expected, contrast, related]) => ({
        command,
        criterion,
        actor,
        expected,
        contrast,
        related,
        route: null,
        availability: "operator only",
        installed:
          {
            bootstrap:
              "installer prerequisite: postgres helper successfully prepared both local stores",
            install:
              "installer prerequisite: installed service started against both stores",
            "installation-id":
              "returned installation identifier used by the destination verifier",
            "import-case": "matching case and identical repeat import result",
            "verify-restore":
              "source and destination agreement with identical repeat verdict",
            inspect:
              "offline manifest cut, changed-digest refusal and exact re-read",
            "repair-blob":
              "source stopped: wrong bytes and application role refused with object still absent, storage role restored original bytes, intact retry preserved inode and modification time",
          }[command] ?? "unobserved",
        memberCredit: 0,
      }),
    ),
    profiles: [...pins.required, ...pins.optional].map((name) => ({
      name,
      policy: pins.required.includes(name) ? "required" : "advertised optional",
      missing: "reject partial Client catalog",
      status: "declared",
      runtime:
        pins.required.includes(name) || name === "definitions"
          ? "see nativeGate.profiles for observed members"
          : "grammar declaration; no independent member credit",
    })),
    exclusions: [
      { surface: "create-scope", status: "ordinary Core", extensionCredit: 0 },
      {
        surface: "unavailable store",
        status: "conditional",
        behavior: "preserve intent and retry after operator repair",
        runtime: "unattributed",
      },
      {
        surface: "external draft",
        status: "admission required separately",
        extensionCredit: 0,
      },
    ],
    refusals: pins.refusals.map((code) => ({
      code,
      entries: spellings.filter((x) => x === code).length,
      behavior: "after-state-change",
      evidence: "declaration only",
    })),
  };
}

export function contractRow(requirement) {
  const row = contract
    .split("\n")
    .find((x) => x.includes('id="' + requirement + '"'));
  const [, subject, fieldDescription, expectation, authority] = records(row)[0];
  assert(subject && fieldDescription && expectation && authority);
  return { subject, fieldDescription, expectation, authority };
}

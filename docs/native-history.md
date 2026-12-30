# Ordinary scope history and JSON Lines transfer

Use the ordinary scope URL returned by `bpim create-scope`. Resolve each path below against its trailing slash. Send the current actor's bearer credential to that configured origin. Discovery and `sys/capabilities` are public. Listing, point history, change catch-up and transfer require a visible ordinary scope. The destination must also allow writes. The Casefile workflow and private archive use separate authority and storage.

## Pages and pins

`GET -/enumerate` returns live heads, including the intrinsic capabilities resource. `GET key/-/revisions` walks stored images oldest first, including the final tombstone. Each `items` entry has a pin at `id.id` and `id.rev`. For example, use `GET key?revision=<rev>` to recover a previous state after the head changes. Unpinned reads of retired IDs return 410.

Encode the `where` and `sort` arrays as JSON query values. For example, this reads issues whose priority is at most two, with smaller numbers first and stable local identity ties.

```sh
curl --get --fail-with-body -H "Authorization: Bearer $BPIM_TOKEN" \
  --data-urlencode 'where=[{"kind":"compare","field":["type"],"op":"eq","value":"Issue"},{"kind":"compare","field":["body","priority"],"op":"le","value":2}]' \
  --data-urlencode 'sort=[{"field":["body","priority"],"direction":"asc"},{"field":["id","id"],"direction":"asc"}]' \
  --data-urlencode 'limit=20' "${base}-/enumerate"
```

Continue at the same route with `after` set to the exact `cursor` string. The service carries the original selection. You can change `limit` between pages. Enumeration and revisions cap pages at 256. A missing cursor means the walk is complete. The ordinary profile declines projection on these reads and on export. The capability document separately describes selectors on point reads.

The server rechecks the caller on every read. The resume key belongs to one scope, principal, route, history target, view and selection. Unsigned, altered and mismatched continuations return 400. When later cuts exhaust the configured snapshot slots, a genuine old continuation returns 410 `cursor-expired`. Restart the walk explicitly if the original snapshot is no longer available.

## Backup and catch-up

`GET -/export` emits current live durable heads as `application/jsonl`. `revisions=true` emits the full immutable sequence in effect order, including retirements. `where` filters whole current images. A history file must be complete and unfiltered. Selectors are refused. A finite response has an explicit byte length.

1. Read the `export-begin` line and save its `changeOrdinal`. The cursor in this record identifies the cut. The header `BDP-Cursor` supplies the next chunk's `after` token when the response is cut by `limit`.
2. Append complete lines from successive chunks in order. The closing `export-end.count` counts all resource lines across the file. A missing end or wrong total indicates an incomplete transfer.
3. Recover later effects with `GET -/changes?after=<changeOrdinal>&limit=100`. Process each JSON line once and persist its positive `ordinal` after handling it. Reconnect after the last processed ordinal. The finite feed uses `application/jsonl`. SSE is disabled. Confirm response completion from HTTP framing, including for an empty tail.
4. With a finite retention policy, an unpositioned read starts at the retained tail. An explicit offset older than the tail returns 410 `cursor-expired`. Start a new export to establish a fresh point. The policy bounds feed availability. Immutable revisions remain accessible.

## Restore and retry

Post the bytes to the destination `-/import` with `Content-Type: application/jsonl`. The address in the opening line is a reference base. The service performs no remote retrieval. The JSON reply has `acceptedThrough`, `credit`, one result per offered record, and cumulative `tallies`. Check the `conflicts` array even on 200. A retired target receiving live content conflicts at its own ordinal. Other valid records proceed. Whole-file framing faults roll back the batch. `filtered: true` is valid for a current transfer. `projected: true` is refused.

- `strategy=set-current` materializes the current image and mints local revisions. With no strategy, a one-shot file containing successive records for an identity is interpreted as a history file. Use `strategy=history-restore` explicitly for full backups, including single-revision histories and resumable loads. Check `core.import.historyRestore` on the destination first.
- `idRoot=team` places records under `team/` and translates local references. `dedup=true` skips existing identities in current mode. `allowStale=true` permits replacing mismatched live heads. `dryRun=true` evaluates one complete request and rolls back. A dry run cannot open a session.
- For chunking, pick a fresh opaque `importId` and keep the scope, actor and strategy fixed. Begin at ordinal 1 with `export-begin`. Every line, including both frames, consumes an ordinal. Each request in a resumable session admits 128 new lines and defers the excess. Send the tail again with `fromOrdinal=acceptedThrough+1`. Include `export-end` only at the end. A complete acknowledgement sets `complete` to true.
- A repeated prefix under the same session returns `deduped` without applying its content. A changed policy or a gap is an error. After a lost response, restart at the first unconfirmed ordinal. The effects and acknowledgement advance atomically. Dry runs and one-shot transfers have no persistent session key.

Restoration verifies a local source image against its immutable stored revision and the importing actor's read access before retaining channel evidence and the source transaction grouping. Other files retain the revision chain and timestamps with writer-supplied principal evidence. Use a private, authenticated channel for files and cursors. Import a backup into a fresh scope to avoid permanent-ID conflicts.

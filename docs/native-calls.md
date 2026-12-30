# Calling ordinary scope operations

Use the ordinary scope URL, including its final slash, and the credential provisioned for that origin. Read the signpost, follow its same-scope `links.serviceMeta` link and check `body.core.call`. A protected Casefile exposes its own read surface. Generic operations only resolve against the ordinary scope catalog and its local operation heads.

## Discover and invoke

The following requests use the public wire binding. Set `base` and `BPIM_TOKEN` as in the ordinary-scope setup. Keep redirects disabled. `reflect` returns installed member bodies including the package authority, member name, parameter declarations, effect markers and offered encodings. The same declaration is available at the member's GET address. Members are intrinsic and support conditional GET. A revision pin or revision history on an intrinsic member is an invalid parameter.

```sh
curl --fail-with-body -H "Authorization: Bearer $BPIM_TOKEN" \
  -H 'Content-Type: application/json' --data '{"arguments":{},"idempotencyKey":"catalog"}' \
  "${base}sys/packages/stdlib/reflect/-/call"

curl --fail-with-body -H "Authorization: Bearer $BPIM_TOKEN" \
  -H 'Content-Type: application/json' --data '{"arguments":{"limit":10},"idempotencyKey":"frontier"}' \
  "${base}sys/packages/issue/ready/-/call"
```

Use a returned issue's `id` object for `arguments.issue`. Including `rev` guards the current local head. A missing, retired, stale or foreign reference cannot mutate another head. `arguments` must be an object, even for an operation with no parameters. Keys bind by their decoded names. Provide a fresh `idempotencyKey` for each new invocation. Direct create uses the HTTP key header. Calls use the body key. Imports use `importId` and record ordinals.

```sh
curl -i -H "Authorization: Bearer $BPIM_TOKEN" -H 'Content-Type: application/json' \
  --data '{"arguments":{"issue":{"id":"first"}},"idempotencyKey":"claim-first"}' \
  "${base}sys/packages/issue/claim/-/call"
```

## Installed surface

The supported issue model is ordinary issue storage in an authenticated scope. Create an `issue` with `body.title`, `body.status` set to `open` and an integer `body.priority` in 0 through 4. A canonical dependency carries `body.source` and `body.target` references. The source depends on the target for `dependency/ready-affecting/hard-blocking/blocks`. The parent is the source for `dependency/ready-affecting/parent-child`.

| Package and path | Behavior | Scope policy |
| --- | --- | --- |
| `stdlib/reflect` | Installed operations, optionally filtered by `authority` and `memberType` | Safe |
| `stdlib/query` | Current heads and intrinsic resources. Required `where`, optional `sort` and positive `limit`. Boolean conditions use the ordinary provider's comparison and sort rules. Traversal is refused and projection is omitted. | Safe |
| `issue/ready` | Open work in priority order. Honors deferrals, live local blocking edges, optional type, exclusion, assignee and limit. | Safe |
| `issue/claim` | Claim one issue for the authenticated principal. A concurrent competing claim can fail with 409. | Writer or owner |
| `issue/unclaim` | Release the acting principal's assignment with optional `ifAssignee`. | Writer or owner |
| `issue/close` | Record closure time and optional `closeReason`. Open children and active blockers require `force` to override. | Writer or owner |
| `issue/reopen` | Clear closure fields and record the optional reopening `reason`. | Writer or owner |
| `native/assign` | Provider extension. Assign 1 through 128 distinct issues to the caller in a single commit. Every reference must pass before any mutation. | Writer or owner |

The installed registry omits write handlers on a read-only scope. Reads of user data require membership. Assignment and provenance always use authenticated identity. Supplied principals retain writer-supplied attribution. A caller cannot grant itself a channel identity in the envelope. Foreign URLs in references are data and never dispatch addresses. No issue operation invokes the private Casefile state machine.

The issue subset does not implement the other issue commands, workflow packs, formula engines, hosted foreign implementations, traversal queries, asynchronous jobs or an arbitrary command interpreter. The ordinary record type is open. Direct issue writes and calls use the ordinary write policy. Use the private workflow API for native leases, approvals and retirement.

## Stored definitions

An ordinary `operation` body selects `issue-ready` or `issue-claim` by the `implementation` field. For example, PUT `{"type":"operation","body":{"implementation":"issue-claim"}}` at `claim-local` and POST to `claim-local/-/call`. The optional body `signature` must equal the closed handler declaration. Read the installed operation's `body.signature` to obtain it. A foreign-authority resource cannot install a local handler. The request cannot select a handler by supplying code, an endpoint or a bearer credential.

Four additional names exist for protocol tests. `echo` has a required numeric `n` and optional nullable string-array `tags`. `always-refuses` and `always-faults` exercise declared failure and dispatched fault. `remove-dependency` is the upstream nullary bare-Rev fixture. It returns the operation's own revision with a matching validator. It does not implement a package edge deletion. None of these bindings is an installed issue member.

## Replies, replay and changes

A refusal before dispatch is a bare Problem. A completed JSON request carries `outcome`, `cause` and `callId`. Success returns 200, declared failure 409 and a dispatched fault the embedded Problem status. Inspect the reply before using the result. A successful reply that is lost can be recovered by repeating the same unsafe invocation in the same scope under the same principal and key. A conflicting invocation is rejected. Retry create with the same key to recover the original pin, even if the proposal changed. Import replay identifies an accepted record by its ordinal under the same transfer and policy.

The provider locks the scope before resolving heads. For unsafe calls it stores the reply, operation pin, frame context and all post-images in one PostgreSQL commit. `call-enter` and `call-leave` bracket the effects in `-/changes`. A declared refusal has an empty frame. A pre-dispatch Problem has no frame. A receipt replay restores the original reply without publishing another transaction. Safe reads create no frame or transaction. Reads can be reevaluated on retry.

`stdlib/query` offers JSON followed by JSON Lines in preference order. Request `Accept: application/jsonl` for a finite sequence. Read each LF-terminated item, check HTTP completion and decode the final unterminated reply with a null success value. A truncated response has an unknown outcome. The provider buffers this finite result before sending a length-delimited response. It offers no SSE or continuation of a partial call. Other installed operations return JSON. Resource changes and export use their own JSON Lines framing.

The feed and stored receipt paths have a common installation definition. Run the existing installer for a fresh provider. The installer checks the exact published function body and refuses drift in an existing development database. Existing ordinary scope data is never dropped or silently converted at startup.

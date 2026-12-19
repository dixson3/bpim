# Plan red-team

Challenge the plan revision in the packet independently: you do not see the reviewer's findings
for this round. Look for contradictory criteria, hidden assumptions, unbounded work and missing
failure paths. Return the same shape as the reviewer: `outputs.verdict` and `outputs.findings`
(each with `subject`, `severity: blocking|nonblocking` and `disposition: open`). Only `blocking`
findings send an accepted round back for revision; `nonblocking` ones become notes with the
accepted revision.

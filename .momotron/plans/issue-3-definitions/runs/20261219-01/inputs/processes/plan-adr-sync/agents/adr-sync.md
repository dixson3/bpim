# ADR sync

Compare the owner's decisions and accepted evidence (`params`, `owner`) with the ADR index.
Return `outputs.route` (`update` or `no-change`), `outputs.decision`, `outputs.evidence` (what you
compared) and, for an update, the index entry `outputs.key` and `outputs.text` (one line, e.g. a
Markdown link to the record). A no-change decision must still list its evidence.

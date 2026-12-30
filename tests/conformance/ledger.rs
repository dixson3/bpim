//! Compare unredacted values only in the database owner's test process.
//! Nothing here calls the provider's serializer or its event decoder.
use serde_json::Value;

fn rows(relation: &Value) -> &[Value] {
    relation.as_array().map(Vec::as_slice).unwrap_or_default()
}

pub(super) fn verify_transition(previous: Option<&str>, observed: &str) {
    if previous == Some(observed) {
        return;
    }
    let before: Value = serde_json::from_str(previous.unwrap_or("[]")).unwrap();
    let after: Value = serde_json::from_str(observed).unwrap();
    for index in [0, 1, 3] {
        // Commits, versions and effects are append only. Heads and receipts
        // have separate expectations for each request in effects.mjs.
        assert!(rows(&after[index]).starts_with(rows(&before[index])));
    }
    let commits = rows(&after[0]);
    let versions = rows(&after[1]);
    let heads = rows(&after[2]);
    let effects = rows(&after[3]);
    for (n, commit) in commits.iter().enumerate() {
        assert_eq!(commit["ordinal"], n + 1);
        assert_eq!(commit["actor"], "alice");
        assert!(commit["cause"].as_str().is_some_and(|c| !c.is_empty()));
    }
    for (i, version) in versions.iter().enumerate().skip(rows(&before[1]).len()) {
        let doc: Value = serde_json::from_str(version["document"].as_str().unwrap()).unwrap();
        let prior = versions[..i]
            .iter()
            .rev()
            .find(|v| v["id"] == version["id"]);
        let expected = prior.map_or(&Value::Null, |v| &v["rev"]);
        assert!(version["previous"] == *expected);
        assert!(doc["id"]["rev"] == version["rev"] && doc["id"]["id"] == version["id"]);
        assert!(
            effects
                .iter()
                .filter(|e| e["id"] == version["id"]
                    && e["rev"] == version["rev"]
                    && e["ordinal"] == version["ordinal"])
                .count()
                == 1
        );
    }
    for head in heads {
        let latest = versions
            .iter()
            .rev()
            .find(|v| v["id"] == head["id"])
            .unwrap();
        assert!(latest["rev"] == head["rev"]);
    }
    // SQL carries the event kind and a foreign key to its version. The
    // transport expands that pair. Check the expansion independently below.
    assert!(
        effects
            .iter()
            .all(|e| matches!(e["event"].as_str(), Some("created" | "updated" | "deleted")))
    );
}

pub(super) fn verify_feed(cut: &str, feed: &str) {
    let cut: Value = serde_json::from_str(cut).unwrap();
    let mut changes = rows(&cut[3]).iter();
    let mut seen = 0;
    for (i, line) in feed.lines().enumerate() {
        let emitted: Value = serde_json::from_str(line).unwrap();
        assert_eq!(emitted["ordinal"], i + 1);
        if matches!(emitted["kind"].as_str(), Some("call-enter" | "call-leave")) {
            continue;
        }
        let effect = changes.next().expect("additional change");
        let index = effect["ordinal"].as_u64().unwrap() as usize;
        let commit = &cut[0][index - 1];
        assert!(emitted["transaction"] == commit["tx"]);
        assert!(emitted["cause"] == commit["cause"]);
        assert!(emitted["kind"] == effect["event"]);
        assert!(
            emitted["subject"]["id"] == effect["id"] && emitted["subject"]["rev"] == effect["rev"]
        );
        seen += 1;
    }
    assert!(seen > 0 && changes.next().is_none());
}

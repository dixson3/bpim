//! Public, data-only inputs shared by the managed HTTP scenarios. No runtime
//! lookup of roles or external files. Select by the returned edition and process.
//!
//! Run `cargo test --locked --test decisions processes:: -- --test-threads=1` with PostgreSQL 16.
//! `editions(LEAF)` supplies the four unmodified sources. The public HTTP helper
//! `processes::casefile_pair` returns the two plan requests with their stored pins.
use bpim::definitions::{Definition, portable};
/// Public original, upstream commit fa35c61904a61dc43ceae53c408fd85e40f4d3c1.
/// SHA-256 66cc8ee68f7e1c430172241ced7c3639f1f65aa5e42fded204f6f017919ae358.
pub const LEAF: &str = include_str!("../fixtures/definitions/momotron-original.edn");
/// Strict control, SHA-256 daf416189aa2e2d4da75808c0383f11f2f019d9b6007c04a04254ceab3515050.
pub const ADAPTED: &str = include_str!("../fixtures/definitions/momotron-adapted.edn");
pub const PLAN_A: &str = include_str!("../fixtures/definitions/casefile/plan-a.edn");
pub const PLAN_B: &str = include_str!("../fixtures/definitions/casefile/plan-b.edn");
pub const REVIEW: &str = include_str!("../fixtures/definitions/casefile/review.edn");

/// Test mutations remove one declaration at a time before publication.
pub fn work_source(accepts: bool, projects: bool) -> String {
    let mut source = LEAF.to_owned();
    if !accepts {
        source = source.replacen(
            ":accepts {:summary {:type :string :required true} :artifacts {:type :array}}",
            "",
            1,
        );
    }
    if !projects {
        source = source.replacen("{:outputs {:summary {:type :string :from :do}}}", "", 1);
    }
    source
}
/// Independently authored plans and shared review. The alias is the edition
/// name. Source IDs and roles are inert strings.
pub fn editions(source: &str) -> [Definition; 4] {
    let sources = [
        ("leaf", source, portable::CASEFILE),
        ("a", PLAN_A, portable::CASEFILE_PLAN),
        ("b", PLAN_B, portable::CASEFILE_PLAN),
        ("checks", REVIEW, portable::CASEFILE),
    ];

    sources.map(|(alias, source, format)| Definition {
        name: alias.to_owned(),
        source_id: format!("cases/{alias}.edn"),
        source: source.to_owned(),
        format: format.to_owned(),
    })
}

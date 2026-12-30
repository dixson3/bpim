use bpim::{Error, definitions::*};
use serde_json::json;
use std::{collections::BTreeMap, path::Path};
fn fixture(name: &str) -> Definition {
    let format = if name.ends_with(".pim.edn")
        || !matches!(
            name,
            "linear.toml" | "checks.toml" | "checks.edn" | "linear.edn"
        ) {
        FORMATS[2]
    } else if name.ends_with("toml") {
        FORMATS[0]
    } else {
        FORMATS[1]
    };
    Definition {
        name: "checks".into(),
        source_id: name.into(),
        format: format.into(),
        source: std::fs::read_to_string(Path::new("tests/fixtures/definitions").join(name))
            .unwrap(),
    }
}
fn rejected(args: &Definition, cause: &str) {
    match validate(args) {
        Err(Error::Definition {
            field,
            cause: detail,
        }) => {
            assert!(!field.is_empty());
            assert!(
                detail.contains(cause),
                "{}: {field} {detail} wanted {cause}",
                args.source_id
            )
        }
        _ => panic!("expected {cause} for {}", args.source_id),
    }
}
#[test]
fn profile_fixtures() {
    for (name, cause) in [
        ("parallel-explicit.edn", "unsupported-form"),
        ("parallel-implicit.edn", "unsupported-parallelism"),
        ("namespace-lock.edn", "invalid-namespace"),
        ("momotron-original.edn", "accepts"),
    ] {
        rejected(&fixture(name), cause)
    }
    let mut original = fixture("momotron-original.edn");
    original.source=original.source.replace("\n                :accepts {:summary {:type :string :required true} :artifacts {:type :array}}","");
    rejected(&original, "outputs");
    for name in ["checks", "linear"] {
        let first = validate(&fixture(&format!("{name}.toml"))).unwrap();
        let second = validate(&fixture(&format!("{name}.edn"))).unwrap();
        assert_eq!(first["graph"], second["graph"]);
        assert_ne!(first["digest"], second["digest"]);
        if name == "checks" {
            assert_eq!(
                first["graph"]["parameters"]["repo"]["uses"],
                json!(["lint.title", "test.title", "report.title"])
            );
            assert_eq!(first["graph"]["steps"][2]["needs"], json!(["lint", "test"]));
            let mut map = BTreeMap::new();
            map.insert("repo".into(), "{{repo}}".into());
            let result = bind(&first["graph"], FORMATS[0], &map).unwrap();
            assert_eq!(result["steps"][0]["title"], "Lint {{repo}}");
            assert!(bind(&first["graph"], FORMATS[0], &BTreeMap::new()).is_err());
        }
    }
    for name in ["linear.pim.edn", "momotron-adapted.edn"] {
        let edition = validate(&fixture(name)).unwrap();
        assert!(edition["graph"]["provenance"]["nodes"].is_object());
        assert!(
            edition["graph"]["steps"].as_array().unwrap().len()
                == if name.starts_with("linear") { 2 } else { 1 }
        );
    }
    let cap = profile("scope");
    assert!(supports(&cap, "scope", FORMATS[2], Some("process")));
    assert!(!supports(&cap, "foreign", FORMATS[0], None));
    assert!(!supports(&json!({}), "scope", FORMATS[1], None));
}
#[test]
fn bounded_readers() {
    let base = fixture("linear.edn");
    let simple = r#"{:formula "x" :version 1 :type "workflow" :steps [{:id "a" :title "a"}]}"#;
    let disguised = Definition {
        source: simple.replace(":formula", "\":formula\""),
        ..base.clone()
    };
    assert!(validate(&disguised).is_err());
    for source in [
        "#tag true",
        "#{:a}",
        "#=(evil)",
        "(eval 1)",
        "{:x 1 :x 2}",
        "{:x}",
        "{:x 1]",
        "{:x #foo 1}",
        "{:x 1} {}",
        r#"{:x "\b"}"#,
        r#"{:x "\u0000"}"#,
        r#"{:x "\uD800"}"#,
        r#"{:x "\uDC00"}"#,
        r#"{:x "\q"}"#,
        "([)]",
        "",
        ":",
        ":x|y",
        "1.0",
        ",,;ignored\n",
        "{:formula \"x\" :version true :type \"workflow\" :steps []}",
    ] {
        let doc = Definition {
            source: source.into(),
            ..base.clone()
        };
        assert!(validate(&doc).is_err(), "{source}");
    }
    for steps in [
        r#"[{:id "a" :title "a" :needs ["b"]} {:id "b" :title "b" :needs ["a"]}]"#,
        r#"[{:id "a" :title "a"} {:id "a" :title "b"}]"#,
        r#"[{:id "a" :title "a" :needs ["b" "b"]} {:id "b" :title "b"}]"#,
        r#"[{:id "a" :title "a" :needs ["b"]}]"#,
        r#"[{:id :a :title "a"}]"#,
        r#"({:id "a" :title "a"})"#,
        r#"[{"id" "a" :title "a"}]"#,
        r#"[{:id "a" :title "{{absent}}"}]"#,
        r#"[{:id "a" :title "{{oops"}]"#,
        r#"[{:id "a" :title "x" :extra 1}]"#,
    ] {
        let doc = Definition {
            source: format!("{{:formula \"x\" :version 1 :type \"workflow\" :steps {steps}}}"),
            ..base.clone()
        };
        assert!(validate(&doc).is_err(), "{steps}")
    }
    for depth in [32, 33] {
        let nested = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        let args = Definition {
            source: nested,
            ..base.clone()
        };
        assert_eq!(
            matches!(validate(&args),Err(Error::Definition{cause,..}) if cause=="nesting-limit"),
            depth == 33
        )
    }
    let mut d = base.clone();
    d.source = format!("{simple};{}", "a".repeat(MAX_BYTES - simple.len() - 1));
    assert!(validate(&d).is_ok());
    d.source.push('x');
    rejected(&d, "size-limit");
    let toml = fixture("checks.toml");
    for (suffix, cause) in [
        ("\nunknown=nan", "nonfinite-number"),
        ("\nunknown=inf", "nonfinite-number"),
        ("\nchildren=[{id='nested'}]", "unknown-field"),
        ("\0", "invalid-text"),
    ] {
        rejected(
            &Definition {
                source: format!("{}{suffix}", toml.source),
                ..toml.clone()
            },
            cause,
        )
    }
    let mut native = fixture("linear.pim.edn");
    native.source = native.source.replace("Lint (literal)", "{{repo}}");
    let graph = &validate(&native).unwrap()["graph"];
    let bound = bind(graph, &native.format, &BTreeMap::new()).unwrap();
    assert_eq!(bound["steps"][0]["title"], "{{repo}}");
    assert_eq!(bound["resolved"]["repo"], "");
    assert_eq!(bound["defaulted"], json!(["repo"]));
}
#[test]
fn binding_and_render_byte_budgets() {
    let args = fixture("checks.toml");
    let graph = validate(&args).unwrap()["graph"].clone();
    let key = String::from("repo");
    let mut supplied = BTreeMap::from([(key.clone(), "x".repeat(MAX_BYTES - 12))]);
    assert!(bind(&graph, &args.format, &supplied).is_ok());
    supplied.get_mut(&key).unwrap().push('x');
    assert!(bind(&graph, &args.format, &supplied).is_err());
    let mut graph = graph;
    graph["description"] = json!("{{repo}}".repeat(16));
    graph["steps"] = json!([]);
    supplied.insert(key.clone(), "é".repeat(MAX_RENDER / 32));
    assert_eq!(
        bind(&graph, &args.format, &supplied).unwrap()["description"]
            .as_str()
            .unwrap()
            .len(),
        MAX_RENDER
    );
    supplied.get_mut(&key).unwrap().push('x');
    assert!(bind(&graph, &args.format, &supplied).is_err());
}

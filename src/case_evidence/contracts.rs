use super::*;
use ring::signature::KeyPair;

// A trusted signer alone cannot authorize an unsupported discovery contract.
#[test]
fn authenticated_but_incompatible_evidence_is_rejected() {
    let origin = "http://localhost:14783";
    let case = Case {
        id: CaseId(Uuid::new_v4()),
        address: format!("{origin}/scopes/{}/", Uuid::new_v4()),
        generation: 1,
        state: "active".to_string(),
    };
    let discovery = snapshot(origin, &case).unwrap();
    let authority = key().unwrap();
    let issuer = URL_SAFE_NO_PAD.encode(authority.public_key().as_ref());
    let pin = Pin {
        id: "example".into(),
        rev: Uuid::new_v4(),
    };
    let record = Resource {
        id: pin.clone(),
        kind: "bpim/input".into(),
        body: json!({"field":"published"}),
    };
    let cut = json!({"format":FORMAT,"issuer":issuer,"case":case,"store":case.address,"cursor":1,"discovery":discovery,"resources":{(pin.rev.to_string()):record},"heads":{"example":pin},"history":{"example":[pin]},"events":[{"sequence":1,"digest":"f".repeat(64)}],"counts":{"revisions":1,"heads":1,"events":1,"artifacts":0,"kinds":{"bpim/input":1}},"artifacts":{}});
    let inspect = |doc: Value| {
        let signature = authority.sign(&bytes(&doc).unwrap());
        let batch =
            bytes(&json!({"document":doc,"signature":URL_SAFE_NO_PAD.encode(signature.as_ref())}))
                .unwrap();
        let trusted = Anchor {
            issuer: issuer.clone(),
            digest: sha(&batch),
            case: case.id.clone(),
            store: case.address.clone(),
            generation: 1,
            cursor: 1,
            discovery_digest: sha(&bytes(&doc["discovery"]).unwrap()),
        };
        Reader::verify(&batch, &trusted)
    };
    assert_eq!(
        inspect(cut.clone()).unwrap().current("example").unwrap(),
        record
    );
    for field in [
        "service",
        "capabilities",
        "catalog",
        "members",
        "schemas",
        "package",
        "version",
        "protocol",
        "binding",
        "definitions",
        "store",
        "origin",
    ] {
        let mut invalid = cut.clone();
        invalid["discovery"].as_object_mut().unwrap().remove(field);
        assert!(inspect(invalid).is_err(), "{field}");
    }
    let mut bad = cut.clone();
    bad["discovery"]["schemas"]["claim-observer"]["parameters"] = json!("a".repeat(64));
    assert!(inspect(bad).is_err());
    let mut swapped = cut.clone();
    swapped["discovery"]["service"] = snapshot(
        "http://localhost:14987",
        &Case {
            address: case.address.replace("14783", "14987"),
            ..case.clone()
        },
    )
    .unwrap()["service"]
        .clone();
    assert!(inspect(swapped).is_err());
    let mut unexpected = cut.clone();
    unexpected["artifacts"]["substitute"] = artifact(b"third party");
    unexpected["counts"]["artifacts"] = json!(1);
    assert!(inspect(unexpected).is_err());
    let mut counts = cut;
    counts["counts"]["events"] = json!(2);
    assert!(inspect(counts).is_err());
}

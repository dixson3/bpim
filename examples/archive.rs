//! Destructive walkthrough on three fresh installations. All operations use the public library.
use bpim::{
    Config, Provider, Provision,
    archive::{Storage, restore::*},
    definitions::{Definition, FORMATS},
};
use serde_json::{Value, json};
use std::{env, fs, io::Read, os::unix::fs::PermissionsExt, path::Path, time::Instant};
use tempfile::TempDir;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn protected() -> Result<TempDir> {
    Ok(tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?)
}
fn copy_pair(source: &Path, dst: &Path) -> Result<()> {
    for item in fs::read_dir(source)? {
        let item = item?;
        let path = dst.join(item.file_name());
        let kind = item.file_type()?;
        if kind.is_dir() {
            fs::create_dir(&path)?;
            fs::set_permissions(&path, item.metadata()?.permissions())?;
            copy_pair(&item.path(), &path)?;
        } else if kind.is_file() {
            fs::copy(item.path(), path)?;
        } else {
            return Err("unexpected package member".into());
        }
    }
    Ok(())
}
fn url(site: &str, role: &str) -> Result<String> {
    Ok(env::var(format!("BPIM_{site}_{role}_URL"))?)
}
async fn service(site: &str, origin: &str, root: &Path, key: &Path) -> Result<Provider> {
    let db = Provider::connect(Config {
        database_url: url(site, "APP")?,
        origin: origin.into(),
        credentials: [
            ("owner".into(), format!("owner-{site}")),
            ("worker".into(), format!("worker-{site}")),
        ]
        .into(),
        humans: Default::default(),
    })
    .await?;
    db.enable_archive(Storage::open(root, key)?)?;
    Ok(db)
}

#[tokio::main]
async fn main() -> Result<()> {
    let start = Instant::now();
    let store = protected()?;
    let keys = protected()?;
    let key = keys.path().join("archive.key");
    let mut secret = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut secret)?;
    fs::write(&key, secret)?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
    let source = service("SOURCE", "http://localhost:49111", store.path(), &key).await?;
    assert!(source.authenticate("outsider").is_err());
    let owner = source.authenticate("owner-SOURCE")?;
    let worker = source.authenticate("worker-SOURCE")?;
    let provision = |name: &str| Provision {
        key: name.into(),
        title: "Measure archive".into(),
    };
    let case = owner.provision(provision("first")).await?;
    let neighbor = owner.provision(provision("neighbor")).await?;
    assert_eq!(owner.provision(provision("first")).await?, case);
    assert_eq!(owner.open(&case.id).await?, case);
    assert!(owner.list().await?.contains(&neighbor));
    assert!(worker.open(&case.id).await.is_err());
    let first_scope = source.scope(&case.address)?;
    let head = owner.show(&first_scope, "casefile", None).await?;
    assert_eq!(
        owner
            .show(&first_scope, "casefile", Some(head.id.rev))
            .await?,
        head
    );
    let bytes = b"equal bytes in separate locations";
    let blob = owner.register_blob(&case, "register", bytes).await?;
    assert_eq!(
        owner.register_blob(&neighbor, "register", bytes).await?,
        blob
    );
    let formula = owner
        .workflow(
            &case,
            "publish-definition",
            "checks",
            json!(Definition {
                name: "checks".into(),
                source_id: "example".into(),
                format: FORMATS[0].into(),
                source: include_str!("../tests/fixtures/definitions/checks.toml").into(),
            }),
        )
        .await?;
    let plan=owner.workflow(&case,"put-revision","plan",json!({"id":"plan","kind":"plan","body":{"formula_pins":[formula],"evidence":blob.reference()}})).await?;
    let mut calls = Vec::new();
    for repo in ["frontend", "backend"] {
        let input =
            json!({"definition":formula,"plan":plan,"target":"process","bindings":{"repo":repo}});
        let ack = owner
            .workflow(&case, "invoke-definition", repo, input.clone())
            .await?;
        calls.push((repo, input, ack));
    }
    assert_ne!(calls[0].2["run"], calls[1].2["run"]);
    owner
        .workflow(&case, "grant-worker", "grant", json!({"worker":"worker"}))
        .await?;
    let lint = &calls[0].2["steps"]["lint"]["occurrence"];
    let first = worker
        .workflow(
            &case,
            "claim",
            "initial",
            json!({"occurrence":lint,"duration_seconds":90}),
        )
        .await?;
    let body = json!({"occurrence_id":lint["id"],"attempt_id":first["attempt"]["id"],"token":first["token"],
        "submission":{"verdict":"passed","commit":"a".repeat(40),"evidence":{"inspection":{"data":{"passed":true},"blobs":[blob.reference()]},"secret":"private-example-value"},"refs":[],"amendment":null}});
    let accepted = worker
        .workflow(&case, "complete", "finish", body.clone())
        .await?;
    let args =
        json!({"occurrence":calls[1].2["steps"]["lint"]["occurrence"],"duration_seconds":90});
    let grant = worker
        .workflow(&case, "claim", "lease", args.clone())
        .await?;
    owner.close_case(&case, "close", "preserve").await?;
    let cut = owner.seal(&case, "seal").await?["cut"]
        .as_i64()
        .ok_or("missing cut")?;
    let sealed = start.elapsed();
    owner.export(&case, cut).await?;
    let result = owner.verify_archive(&case, cut).await?;
    let ticket: Ticket = serde_json::from_value(result["ticket"].clone())?;
    let media = protected()?;
    let secrets = protected()?;
    let key_copy = secrets.path().join("key");
    fs::copy(&key, &key_copy)?;
    copy_pair(
        &store.path().join("bundles").join(&ticket.entry.locator),
        media.path(),
    )?;
    let inspection = media.path().join("inspection");
    bpim::archive::inspect(&inspection, Some(&ticket.entry.public_digest))?;
    let public = fs::read(inspection.join("manifest.json"))?;
    for private in [
        body["submission"]["evidence"]["secret"]
            .as_str()
            .ok_or("missing evidence")?,
        "worker-SOURCE",
        "owner-SOURCE",
        grant["token"].as_str().ok_or("missing lease")?,
    ] {
        assert!(
            !public
                .windows(private.len())
                .any(|w| w == private.as_bytes())
        );
    }
    assert!(bpim::archive::inspect(&inspection, Some(&"0".repeat(64))).is_err());
    let authenticated = bpim::archive::read_resume(media.path(), &key_copy, &ticket.entry)?;
    let rows: serde_json::Map<String, Value> = authenticated
        .inventory
        .as_object()
        .ok_or("missing inventory")?
        .iter()
        .filter_map(|(name, value)| {
            value
                .as_array()
                .map(|array| (name.clone(), json!(array.len())))
        })
        .collect();
    assert_eq!(
        authenticated
            .files
            .get(&blob.digest)
            .ok_or("missing registration")?,
        bytes
    );
    let published = start.elapsed();
    let mut intervals = Vec::new();
    for (site, origin) in [
        ("FIRST", "http://localhost:49112"),
        ("SECOND", "http://localhost:49113"),
    ] {
        let home = protected()?;
        let importer = url(site, "IMPORT")?;
        let request = ImportRequest {
            ticket: ticket.clone(),
            destination: Destination {
                installation: installation_id(&importer).await?,
                origin: origin.into(),
                authority: ticket.authority.clone(),
            },
        };
        let then = Instant::now();
        let receipt =
            import_package(&importer, media.path(), &key_copy, home.path(), &request).await?;
        assert_eq!(
            receipt,
            import_package(&importer, media.path(), &key_copy, home.path(), &request).await?
        );
        let receiver = service(site, origin, home.path(), &key_copy).await?;
        assert!(receiver.authenticate("owner-SOURCE").is_err());
        let admin = receiver.authenticate(&format!("owner-{site}"))?;
        let agent = receiver.authenticate(&format!("worker-{site}"))?;
        let copy = admin.open(&case.id).await?;
        assert_ne!(copy.address, case.address);
        assert_eq!(copy.state, "replay-only");
        for (key, body, response) in &calls {
            assert_eq!(
                admin
                    .workflow(&copy, "invoke-definition", key, body.clone())
                    .await?,
                *response
            );
        }
        let replayed = agent
            .workflow(&copy, "claim", "lease", args.clone())
            .await?;
        assert!(replayed == grant, "private claim receipt changed");
        assert!(
            agent
                .workflow(&copy, "claim", "fresh", args.clone())
                .await
                .is_err()
        );
        assert_eq!(
            agent
                .workflow(&copy, "complete", "finish", body.clone())
                .await?,
            accepted
        );
        assert!(
            admin
                .workflow(&copy, "complete", "finish", body.clone())
                .await
                .is_err()
        );
        assert_eq!(
            fs::read(
                home.path()
                    .join("blobs")
                    .join(ticket.scope_id.to_string())
                    .join(&blob.digest)
            )?,
            bytes
        );
        let replay = then.elapsed();
        if site == "FIRST" {
            verify_restore(
                &url("SOURCE", "VERIFY")?,
                &url(site, "VERIFY")?,
                store.path(),
                &key,
                home.path(),
                &request,
            )
            .await?;
            let result = owner.retire_case(&case, &ticket.entry, "retire").await?;
            assert_eq!(
                result,
                owner.retire_case(&case, &ticket.entry, "retire").await?
            );
            assert!(
                owner
                    .workflow(&case, "invoke-definition", calls[0].0, calls[0].1.clone())
                    .await
                    .is_err()
            );
            owner
                .workflow(
                    &neighbor,
                    "put-revision",
                    "after",
                    json!({"id":"input","kind":"input","body":{"proof":blob.reference()}}),
                )
                .await?;
            assert_eq!(owner.provision(provision("first")).await?.state, "retired");
            assert!(owner.show(&first_scope, "casefile", None).await.is_err());
            assert!(
                !store
                    .path()
                    .join("blobs")
                    .join(ticket.scope_id.to_string())
                    .exists()
            );
            let scope = source.scope(&neighbor.address)?;
            assert_eq!(
                fs::read(
                    store
                        .path()
                        .join("blobs")
                        .join(scope.0.to_string())
                        .join(&blob.digest)
                )?,
                bytes
            );
            source.close().await;
        }
        let activated = admin
            .activate(&copy, "activate", cut, &ticket.entry.private_digest)
            .await?;
        assert_eq!(activated["generation"], case.generation + 1);
        assert_eq!(admin.open(&case.id).await?.state, "active");
        let active = admin.open(&case.id).await?;
        assert!(
            agent
                .workflow(&active, "claim", "lease", args.clone())
                .await
                .is_err()
        );
        let next = agent
            .workflow(&active, "claim", "new-lease", args.clone())
            .await?;
        assert_ne!(next["attempt"], grant["attempt"]);
        receiver.close().await;
        intervals.push(json!({"site":site,"import_retry_and_replay_us":replay.as_micros(),"total_us":then.elapsed().as_micros()}));
    }
    let report: Value = json!({"rows":rows,"case_id":case.id,"neighbor":neighbor.id,"cut":cut,"through_seal_us":sealed.as_micros(),"export_verify_transport_us":(published-sealed).as_micros(),"public_bytes":ticket.entry.public_bytes,"private_bytes":ticket.entry.private_bytes,"destinations":intervals,"elapsed_us":start.elapsed().as_micros()});
    println!("{report}");
    Ok(())
}

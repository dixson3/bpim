use bpim::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection};
use std::process::Command;
use uuid::Uuid;

mod support;
use support::Cluster;

#[tokio::test]
async fn child_start_requires_a_checked_generation_ten_predecessor() {
    let cluster = Cluster::start().await;
    let root = cluster.url("postgres");
    bootstrap(&root).await.unwrap();
    let installer = cluster.url("bpim_installer");
    let runtime = cluster.url("bpim_app");
    install(&installer).await.unwrap();
    let mut schema = PgConnection::connect(&installer).await.unwrap();
    // Recreate the exact previous bodies on the unchanged schema-10 layout.
    let receipt = include_str!("../src/restore.sql")
        .split("CREATE OR REPLACE FUNCTION bpim.receipt")
        .nth(1)
        .unwrap()
        .split("$$;")
        .next()
        .unwrap();
    let guard = include_str!("../src/guards.sql")
        .split("$$;")
        .next()
        .unwrap()
        .replace(
            "CREATE FUNCTION bpim.case_guard",
            "CREATE OR REPLACE FUNCTION bpim.case_guard",
        );
    let old = format!(
        "{guard}$$;\nDROP TABLE IF EXISTS bpim.publication_calls;\nCREATE OR REPLACE FUNCTION bpim.receipt{receipt}$$;\n{}",
        include_str!("../src/generations.sql")
    );
    sqlx::raw_sql(&old).execute(&mut schema).await.unwrap();
    let current = "SELECT version FROM bpim.version";
    assert_eq!(
        sqlx::query_scalar::<_, i32>(current)
            .fetch_one(&mut schema)
            .await
            .unwrap(),
        10
    );
    assert!(matches!(
        Provider::connect(config(&runtime, "http://localhost")).await,
        Err(Error::Installation)
    ));
    sqlx::raw_sql(&old.replace("SELECT q.args,q.result", "SELECT  q.args,q.result"))
        .execute(&mut schema)
        .await
        .unwrap();
    assert!(matches!(
        install(&installer).await,
        Err(Error::Installation)
    ));
    assert_eq!(
        sqlx::query_scalar::<_, i32>(current)
            .fetch_one(&mut schema)
            .await
            .unwrap(),
        10
    );
    sqlx::raw_sql(&old).execute(&mut schema).await.unwrap();
    let mut rootdb = PgConnection::connect(&root).await.unwrap();
    sqlx::raw_sql("CREATE FUNCTION public.stop_child_migration() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'interrupt migration'; END $$; CREATE EVENT TRIGGER interrupt_child ON ddl_command_start WHEN TAG IN ('CREATE FUNCTION') EXECUTE FUNCTION public.stop_child_migration();").execute(&mut rootdb).await.unwrap();
    assert!(install(&installer).await.is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i32>(current)
            .fetch_one(&mut schema)
            .await
            .unwrap(),
        10
    );
    sqlx::raw_sql(
        "DROP EVENT TRIGGER interrupt_child; DROP FUNCTION public.stop_child_migration();",
    )
    .execute(&mut rootdb)
    .await
    .unwrap();
    tokio::try_join!(install(&installer), install(&installer)).unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i32>(current)
            .fetch_one(&mut schema)
            .await
            .unwrap(),
        12
    );
    Provider::connect(config(&runtime, "http://localhost"))
        .await
        .unwrap();
    let mut app = PgConnection::connect(&runtime).await.unwrap();
    assert!(
        sqlx::query("SELECT * FROM bpim.receipts")
            .execute(&mut app)
            .await
            .is_err()
    );
    sqlx::raw_sql("GRANT SELECT ON bpim.receipts TO bpim_app")
        .execute(&mut schema)
        .await
        .unwrap();
    assert!(matches!(
        install(&installer).await,
        Err(Error::Installation)
    ));
    assert!(matches!(
        Provider::connect(config(&runtime, "http://localhost")).await,
        Err(Error::Installation)
    ));
}

fn config(url: &str, origin: &str) -> Config {
    Config {
        database_url: url.into(),
        origin: origin.into(),
        credentials: [
            ("alice".into(), "one".into()),
            ("bob".into(), "two".into()),
            ("human".into(), "three".into()),
        ]
        .into(),
        humans: ["human".into()].into(),
    }
}
fn request(key: &str) -> Provision {
    Provision {
        key: key.into(),
        title: "Alice case".into(),
    }
}
#[tokio::test]
async fn credentials_are_confined_to_the_validated_origin() {
    let secret = "never-include-this-value";
    let private = config(
        &format!("postgresql://login:{secret}@db/registry"),
        "https://example.org",
    );
    assert!(!format!("{private:?}").contains(secret));
    let failure = install(&private.database_url).await.unwrap_err();
    assert!(matches!(failure, Error::Invalid));
    assert!(!format!("{failure:?}").contains(secret));
    for url in [
        "file:///tmp",
        "http://user@host",
        "http://user:secret@host",
        "http://host?x",
        "https://host#frag",
        "http://host/path",
        "http://host/..",
        "http://host/%2e",
        "http://host//",
        "http://host\\evil",
        "//host",
        "ftp://host",
    ] {
        assert!(
            matches!(Client::new(url, secret.into()), Err(Error::Invalid)),
            "{url}"
        );
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let destination = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect = format!("http://{}/trap", destination.local_addr().unwrap());
    let app = axum::Router::new()
        .fallback(move || async move { axum::response::Redirect::temporary(&redirect) });
    let server = tokio::spawn(axum::serve(listener, app).into_future());
    let http = Client::new(&base, secret.into()).unwrap();
    assert!(!format!("{http:?}").contains(secret));
    let failure = http.list().await.unwrap_err();
    assert!(!format!("{failure:?}").contains(secret));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(150), destination.accept())
            .await
            .is_err()
    );
    server.abort();
    let _ = server.await;
}

async fn snapshot(admin: &mut PgConnection) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_array(
        (SELECT jsonb_agg(c ORDER BY id) FROM bpim.cases c),
        (SELECT jsonb_agg(q ORDER BY principal,key) FROM bpim.requests q),
        (SELECT jsonb_agg(r ORDER BY scope,id,rev) FROM bpim.revisions r),
        (SELECT jsonb_agg(h ORDER BY scope,id) FROM bpim.current_resource h))",
    )
    .fetch_one(admin)
    .await
    .unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_install_upgrades_native_registry_without_rewriting_pins() {
    let cluster = Cluster::start().await;
    let root = cluster.url("postgres");
    bootstrap(&root).await.unwrap();
    let installer = cluster.url("bpim_installer");
    let runtime = cluster.url("bpim_app");
    let mut schema = PgConnection::connect(&installer).await.unwrap();
    sqlx::raw_sql(include_str!("../src/install.sql"))
        .execute(&mut schema)
        .await
        .unwrap();
    let mut app = PgConnection::connect(&runtime).await.unwrap();
    let old: String =
        sqlx::query_scalar("SELECT bpim.provision('alice','native-1','Saved','http://localhost')")
            .fetch_one(&mut app)
            .await
            .unwrap();
    let mut db = PgConnection::connect(&root).await.unwrap();
    let baseline = snapshot(&mut db).await;
    assert!(matches!(
        Provider::connect(config(&runtime, "http://localhost")).await,
        Err(Error::Installation)
    ));
    assert_eq!(baseline, snapshot(&mut db).await);
    tokio::try_join!(install(&installer), install(&installer)).unwrap();
    assert_eq!(snapshot(&mut db).await, baseline);
    let provider = Provider::connect(config(&runtime, "http://localhost"))
        .await
        .unwrap();
    let session = provider.authenticate("one").unwrap();
    let descriptor = session
        .provision(Provision {
            key: "native-1".into(),
            title: "Saved".into(),
        })
        .await
        .unwrap();
    assert_eq!(descriptor.id.0.to_string(), old);
    assert_eq!(snapshot(&mut db).await, baseline);
    let result = session
        .workflow(
            &descriptor,
            "put-revision",
            "init",
            json!({"id":"plan","kind":"plan","body":{}}),
        )
        .await
        .unwrap();
    let provider_again = Provider::connect(config(&runtime, "http://localhost"))
        .await
        .unwrap();
    let recovered = provider_again.authenticate("one").unwrap();
    assert_eq!(
        json!(
            recovered
                .show(&provider.scope(&descriptor.address).unwrap(), "plan", None)
                .await
                .unwrap()
                .id
        ),
        result
    );
    provider.close().await;
    provider_again.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn lifecycle() {
    let cluster = Cluster::start().await;
    let admin_url = cluster.url("postgres");
    let mut admin = PgConnection::connect(&admin_url).await.unwrap();
    let version: String = sqlx::query_scalar("SHOW server_version")
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert!(version.starts_with("16."));
    bootstrap(&admin_url).await.unwrap();
    bootstrap(&admin_url).await.unwrap();
    let installer = cluster.url("bpim_installer");
    let app = cluster.url("bpim_app");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    assert!(install(&app).await.is_err());
    sqlx::query("CREATE SCHEMA bpim_registry")
        .execute(&mut admin)
        .await
        .unwrap();
    assert!(matches!(
        install(&installer).await,
        Err(Error::Installation)
    ));
    sqlx::query("DROP SCHEMA bpim_registry")
        .execute(&mut admin)
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE FUNCTION public.interrupt() RETURNS event_trigger LANGUAGE plpgsql AS $$BEGIN
            RAISE EXCEPTION 'interrupted';END$$;
        CREATE EVENT TRIGGER interrupt ON ddl_command_end
         WHEN TAG IN ('CREATE FUNCTION') EXECUTE FUNCTION public.interrupt()",
    )
    .execute(&mut admin)
    .await
    .unwrap();
    assert!(install(&installer).await.is_err());
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM pg_namespace WHERE nspname='bpim')"
        )
        .fetch_one(&mut admin)
        .await
        .unwrap()
    );
    sqlx::raw_sql("DROP EVENT TRIGGER interrupt;DROP FUNCTION public.interrupt()")
        .execute(&mut admin)
        .await
        .unwrap();
    tokio::try_join!(install(&installer), install(&installer)).unwrap();
    install(&installer).await.unwrap();
    for (sql, revert) in [
        (
            "ALTER TABLE bpim.cases RENAME COLUMN state TO wrong_name",
            "ALTER TABLE bpim.cases RENAME COLUMN wrong_name TO state",
        ),
        (
            "UPDATE bpim.version SET version=99",
            "UPDATE bpim.version SET version=12",
        ),
        (
            "ALTER ROLE bpim_app CREATEDB",
            "ALTER ROLE bpim_app NOCREATEDB",
        ),
        (
            "GRANT INSERT ON bpim.cases TO bpim_app",
            "REVOKE INSERT ON bpim.cases FROM bpim_app",
        ),
        (
            "GRANT bpim_storage TO bpim_app",
            "REVOKE bpim_storage FROM bpim_app",
        ),
        (
            "GRANT EXECUTE ON FUNCTION bpim.provision(text,text,text,text) TO PUBLIC",
            "REVOKE EXECUTE ON FUNCTION bpim.provision(text,text,text,text) FROM PUBLIC",
        ),
        (
            "GRANT SELECT ON bpim.requests TO bpim_verifier",
            "REVOKE SELECT ON bpim.requests FROM bpim_verifier",
        ),
        (
            "GRANT UPDATE(title) ON bpim.requests TO bpim_app",
            "REVOKE UPDATE(title) ON bpim.requests FROM bpim_app",
        ),
        (
            "ALTER FUNCTION bpim.provision(text,text,text,text) RESET search_path",
            "ALTER FUNCTION bpim.provision(text,text,text,text) SET search_path=pg_catalog,bpim,pg_temp",
        ),
        (
            "ALTER ROLE bpim_storage BYPASSRLS",
            "ALTER ROLE bpim_storage NOBYPASSRLS",
        ),
    ] {
        sqlx::query(sql).execute(&mut admin).await.unwrap();
        assert!(install(&installer).await.is_err(), "{sql}");
        assert!(
            Provider::connect(config(&app, &base)).await.is_err(),
            "{sql}"
        );
        sqlx::query(revert).execute(&mut admin).await.unwrap();
    }
    assert!(Provider::connect(config(&installer, &base)).await.is_err());
    for name in ["bpim_storage", "bpim_verifier", "bpim_importer"] {
        let mut restricted = PgConnection::connect(&cluster.url(name)).await.unwrap();
        assert!(
            sqlx::query("SELECT * FROM bpim.cases")
                .execute(&mut restricted)
                .await
                .is_err()
        );
        assert!(
            Provider::connect(config(&cluster.url(name), &base))
                .await
                .is_err()
        );
    }
    let mut runtime = PgConnection::connect(&app).await.unwrap();
    for denied in [
        "CREATE TABLE bpim.extra(id int)",
        "CREATE TEMP TABLE shadow(id int)",
        "DELETE FROM bpim.requests",
        "UPDATE bpim.version SET version=11",
        "SET ROLE bpim_installer",
    ] {
        assert!(
            sqlx::query(denied).execute(&mut runtime).await.is_err(),
            "{denied}"
        );
    }
    let mut duplicate = config(&app, &base);
    duplicate.credentials.insert("bob".into(), "one".into());
    assert!(matches!(
        Provider::connect(duplicate).await,
        Err(Error::Invalid)
    ));
    let mut unknown = config(&app, &base);
    unknown.humans.insert("unknown".into());
    assert!(matches!(
        Provider::connect(unknown).await,
        Err(Error::Invalid)
    ));
    let provider = Provider::connect(config(&app, &base)).await.unwrap();
    let alice = provider.authenticate("one").unwrap();
    let bob = provider.authenticate("two").unwrap();
    let server = tokio::spawn(axum::serve(listener, router(provider.clone())).into_future());
    let http = Client::new(&base, "one".into()).unwrap();
    let create = request("shared");
    // Hold the actual request lock until both independent sessions are waiting.
    let mut blocker = admin.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('alice'),hashtext('shared'))")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let local = tokio::spawn({
        let alice = alice.clone();
        let create = create.clone();
        async move { alice.provision(create).await }
    });
    let remote = tokio::spawn({
        let base = base.clone();
        let create = create.clone();
        async move {
            Client::new(&base, "one".into())
                .unwrap()
                .provision(&create)
                .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_locks
                   WHERE locktype='advisory' AND NOT granted
                   AND pg_backend_pid()=ANY(pg_blocking_pids(pid))",
            )
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
            if waiting == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both transports must contend before commit");
    blocker.commit().await.unwrap();
    let direct = local.await.unwrap().unwrap();
    let wire = remote.await.unwrap().unwrap();
    assert_eq!(direct, wire);
    assert!(
        Provider::connect(config(&app, "https://changed.example"))
            .await
            .is_err()
    );
    assert_eq!(direct.generation, 1);
    assert_eq!(direct.state, "active");
    let scope = http.scope(&direct.address).unwrap();
    let rows: (String, String, String, i64, i64) = sqlx::query_as(
        "SELECT c.owner_id,c.address,q.title,
        (SELECT count(*) FROM bpim.revisions WHERE scope=c.scope),
        (SELECT count(*) FROM bpim.current_resource WHERE scope=c.scope)
        FROM bpim.cases c JOIN bpim.requests q ON c.id=q.case_id
        WHERE q.principal='alice' AND q.key='shared' AND c.id=$1 AND c.scope=$2",
    )
    .bind(direct.id.0.to_string())
    .bind(scope.0.to_string())
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_eq!(
        rows,
        (
            "alice".into(),
            direct.address.clone(),
            create.title.clone(),
            1,
            1
        )
    );
    assert_eq!(snapshot(&mut admin).await[0].as_array().unwrap().len(), 1);
    for invalid in [
        "../secret",
        ".",
        "/casefile",
        "a//b",
        "a/-",
        "%2e%2e",
        "foo%2Fbar",
        "a?x",
        "a#x",
        "a\\b",
        "https://invalid",
    ] {
        assert!(matches!(
            http.show(&direct.address, invalid, None).await,
            Err(Error::Invalid)
        ));
        assert!(matches!(
            alice.show(&scope, invalid, None).await,
            Err(Error::Invalid)
        ));
    }
    let mut wrong = direct.clone();
    wrong.address = scope.0.to_string();
    for bad in [
        direct.address.replace("http:", "https:"),
        direct.address.replace("127.0.0.1", "localhost"),
        format!("{}?", direct.address),
        format!("{}#x", direct.address),
        format!("{}../", direct.address),
        format!("{}%2e/", direct.address),
        wrong.address,
    ] {
        assert!(matches!(
            http.show(&bad, "casefile", None).await,
            Err(Error::Invalid)
        ));
    }
    for invalid in [
        json!({"id":"x","rev":null}),
        json!({"id":"x","scope":false}),
        json!({"id":"x","rev":""}),
        json!({"id":"x","extra":true}),
    ] {
        assert!(serde_json::from_value::<Reference>(invalid).is_err())
    }
    let original = alice.show(&scope, "casefile", None).await.unwrap();
    assert_eq!(original.body, json!({"title":"Alice case"}));
    assert_eq!(
        original,
        http.show(&direct.address, "casefile", Some(original.id.rev))
            .await
            .unwrap()
    );
    assert!(matches!(
        http.provision(&Provision {
            title: "changed".into(),
            ..create.clone()
        })
        .await,
        Err(Error::Conflict)
    ));
    let other = bob.provision(create.clone()).await.unwrap();
    assert_ne!(other, direct);
    assert_eq!(bob.list().await.unwrap(), std::slice::from_ref(&other));
    assert!(matches!(bob.open(&direct.id).await, Err(Error::Missing)));
    let url = format!("{}casefile", direct.address);
    let foreign = Reference {
        id: "casefile".into(),
        rev: Some(original.id.rev),
        scope: Some(other.address.clone()),
    };
    assert!(matches!(
        http.resolve(&direct, &foreign).await,
        Err(Error::Invalid)
    ));
    let local = Reference {
        scope: None,
        ..foreign
    };
    assert_eq!(http.resolve(&direct, &local).await.unwrap(), original);
    let client = reqwest::Client::new();
    let get = || client.get(&url).bearer_auth("one");
    assert_eq!(
        get()
            .header("bdp-cause", "parent")
            .send()
            .await
            .unwrap()
            .headers()["bdp-cause"],
        "parent"
    );
    for accept in [
        "application/*",
        "*/*",
        "application/json; charset=utf-8",
        "text/plain, application/json;q=.5",
    ] {
        assert_eq!(
            get()
                .header("accept", accept)
                .send()
                .await
                .unwrap()
                .status(),
            200
        )
    }
    for accept in [
        "application/xml",
        "application/*;q=0,*/*",
        "application/json;q=bad",
        "application/json;q=2",
    ] {
        assert_eq!(
            get()
                .header("accept", accept)
                .send()
                .await
                .unwrap()
                .status(),
            406
        )
    }
    let registry = format!("{base}/bpim/v1/casefiles");
    for (outside, absent) in [
        (
            format!("{registry}/{}", other.id.0),
            format!("{registry}/{}", Uuid::new_v4()),
        ),
        (
            format!("{}casefile", other.address),
            format!("{base}/scopes/{}/casefile", Uuid::new_v4()),
        ),
    ] {
        let denied = client.get(outside).bearer_auth("one").send().await.unwrap();
        let missing = client.get(absent).bearer_auth("one").send().await.unwrap();
        assert_eq!(denied.status(), 404);
        assert_eq!(missing.status(), 404);
        assert_eq!(
            denied.json::<Value>().await.unwrap(),
            missing.json::<Value>().await.unwrap()
        );
    }
    for target in [&registry, &url] {
        for credential in ["Basic one", "Bearer wrong", "Bearer  one", "Bearer"] {
            let r = client
                .get(target)
                .header("authorization", credential)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 401);
            assert_eq!(r.headers()["www-authenticate"], "Bearer");
            assert_eq!(r.headers()["cache-control"], "no-store");
        }
        let duplicate = client
            .get(target)
            .bearer_auth("one")
            .header("authorization", "Bearer two")
            .send()
            .await
            .unwrap();
        assert_eq!(duplicate.status(), 401);
    }
    for (bad, key) in [
        (json!({"title":"missing key"}), ""),
        (json!({"title":""}), "bad"),
        (json!({"title":" \n"}), "bad"),
        (json!({"title":"x","owner":"alice"}), "bad"),
        (json!({"title":null}), "bad"),
        (json!({"title":"x".repeat(1001)}), "bad"),
        (json!({"title":"ok"}), &"a".repeat(201)),
    ] {
        let r = client
            .post(&registry)
            .bearer_auth("one")
            .header("idempotency-key", key)
            .json(&bad)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400);
    }
    let absent_id = Uuid::new_v4();
    for (denied, unknown) in [
        (
            format!("{registry}/{}", other.id.0),
            format!("{registry}/{absent_id}"),
        ),
        (
            format!("{}casefile", other.address),
            format!("{base}/scopes/{absent_id}/casefile"),
        ),
    ] {
        let mut problems = vec![];
        for path in [denied, unknown] {
            let r = client.get(path).bearer_auth("one").send().await.unwrap();
            assert_eq!(r.status(), 404);
            assert_eq!(r.headers()["content-type"], "application/problem+json");
            problems.push(r.json::<Value>().await.unwrap());
        }
        assert_eq!(problems[0], problems[1]);
    }
    let response = get().send().await.unwrap();
    let h = response.headers();
    assert_eq!(h["bdp-revision"], BDP_REVISION);
    assert!(!h["bdp-cause"].is_empty());
    assert_eq!(h["etag"], format!("\"{}\"", original.id.rev));
    assert_eq!(h["vary"], "Accept, Authorization");
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(
        format!("{:x}", Sha256::digest(CORE)),
        "4336fdd7ffb06c15fe852ca45dff5647f5b8c6ddbfcbe254d7d32277ae913db2"
    );
    let spec: Value = serde_json::from_str(CORE).unwrap();
    let validate = |status: &str, mime: &str, value: Value| {
        let mut schema =
            spec["paths"]["/{id}"]["get"]["responses"][status]["content"][mime]["schema"].clone();
        schema["components"] = spec["components"].clone();
        jsonschema::draft202012::new(&schema)
            .unwrap()
            .validate(&value)
            .unwrap();
    };
    validate("200", "application/json", response.json().await.unwrap());
    let denied = client.get(&url).bearer_auth("two").send().await.unwrap();
    assert_eq!(denied.status(), 404);
    let problem: Value = denied.json().await.unwrap();
    validate("404", "application/problem+json", problem.clone());
    assert_eq!(
        get()
            .query(&[("revision", "unknown")])
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap(),
        problem
    );
    for (query, status) in [
        ("include=/body", 400),
        ("omit=x", 400),
        ("select=x", 400),
        ("expand=x", 400),
        ("revision=a&revision=b", 400),
        ("unknown=y", 400),
    ] {
        let r = client
            .get(format!("{url}?{query}"))
            .bearer_auth("one")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), status);
        let value: Value = r.json().await.unwrap();
        assert_eq!(
            value["code"],
            if query == "unknown=y" {
                "malformed-request"
            } else {
                "invalid-parameter"
            }
        );
        validate("400", "application/problem+json", value);
    }
    assert_eq!(
        get()
            .header("accept", "application/json;q=0, */*")
            .send()
            .await
            .unwrap()
            .status(),
        406
    );
    assert_eq!(
        client.get(&url).send().await.unwrap().headers()["www-authenticate"],
        "Bearer"
    );
    assert_eq!(
        client
            .post(&url)
            .bearer_auth("one")
            .send()
            .await
            .unwrap()
            .status(),
        405
    );
    let human = provider.authenticate("three").unwrap();
    assert!(human.list().await.unwrap().is_empty());
    sqlx::query("INSERT INTO bpim.workers VALUES($1,'bob')")
        .bind(direct.id.0.to_string())
        .execute(&mut admin)
        .await
        .unwrap();
    assert_eq!(bob.open(&direct.id).await.unwrap(), direct);
    sqlx::query("DELETE FROM bpim.workers")
        .execute(&mut admin)
        .await
        .unwrap();
    for (id, kind, body) in [
        (
            "workflow/policy",
            "bpim/policy",
            json!({"gates":{"review":{"approvers":["human","bob"]}}}),
        ),
        (
            "proposals/frozen",
            "bpim/proposal",
            json!({"gate":{"approvers":["human","bob"]}}),
        ),
    ] {
        let rev = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO bpim.revisions VALUES ($1,$2,$3,$4,$5)")
            .bind(scope.0.to_string())
            .bind(id)
            .bind(&rev)
            .bind(kind)
            .bind(body)
            .execute(&mut admin)
            .await
            .unwrap();
        sqlx::query("INSERT INTO bpim.current_resource VALUES ($1,$2,$3)")
            .bind(scope.0.to_string())
            .bind(id)
            .bind(&rev)
            .execute(&mut admin)
            .await
            .unwrap();
        assert_eq!(human.open(&direct.id).await.unwrap(), direct);
        assert_eq!(
            human.show(&scope, "casefile", None).await.unwrap(),
            original
        );
        assert!(matches!(bob.open(&direct.id).await, Err(Error::Missing)));
        sqlx::query("DELETE FROM bpim.current_resource WHERE id=$1")
            .bind(id)
            .execute(&mut admin)
            .await
            .unwrap();
        assert!(human.list().await.unwrap().is_empty());
    }
    sqlx::query("UPDATE bpim.cases SET state='retired' WHERE id=$1")
        .bind(direct.id.0.to_string())
        .execute(&mut admin)
        .await
        .unwrap();
    assert_eq!(alice.list().await.unwrap()[0].state, "retired");
    assert!(matches!(
        alice.show(&scope, "casefile", None).await,
        Err(Error::Missing)
    ));
    sqlx::query("UPDATE bpim.cases SET state='active' WHERE id=$1")
        .bind(direct.id.0.to_string())
        .execute(&mut admin)
        .await
        .unwrap();
    let exact = original.id.rev;
    let current = Uuid::new_v4();
    sqlx::query("INSERT INTO bpim.revisions VALUES ($1,'casefile',$2,'bpim/casefile',$3)")
        .bind(scope.0.to_string())
        .bind(current.to_string())
        .bind(json!({"title":"later"}))
        .execute(&mut admin)
        .await
        .unwrap();
    sqlx::query("UPDATE bpim.current_resource SET rev=$1 WHERE scope=$2 AND id='casefile'")
        .bind(current.to_string())
        .bind(scope.0.to_string())
        .execute(&mut admin)
        .await
        .unwrap();
    assert_eq!(
        http.show(&direct.address, "casefile", None)
            .await
            .unwrap()
            .id
            .rev,
        current
    );
    assert_eq!(
        http.show(&direct.address, "casefile", Some(exact))
            .await
            .unwrap(),
        original
    );
    assert_eq!(
        alice.show(&scope, "casefile", Some(exact)).await.unwrap(),
        original
    );
    sqlx::query("UPDATE bpim.current_resource SET rev=$1 WHERE scope=$2 AND id='casefile'")
        .bind(exact.to_string())
        .bind(scope.0.to_string())
        .execute(&mut admin)
        .await
        .unwrap();
    let before = snapshot(&mut admin).await;
    assert!(matches!(
        alice
            .provision(Provision {
                title: "changed".into(),
                ..create.clone()
            })
            .await,
        Err(Error::Conflict)
    ));
    assert_eq!(snapshot(&mut admin).await, before);
    sqlx::raw_sql(
        "CREATE FUNCTION public.fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
            RAISE EXCEPTION 'injected';END$$;
        CREATE CONSTRAINT TRIGGER fail AFTER INSERT ON bpim.requests DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION public.fail()",
    )
    .execute(&mut admin)
    .await
    .unwrap();
    assert!(matches!(
        http.provision(&request("retry")).await,
        Err(Error::Unavailable)
    ));
    assert_eq!(snapshot(&mut admin).await, before);
    sqlx::raw_sql("DROP TRIGGER fail ON bpim.requests;DROP FUNCTION public.fail()")
        .execute(&mut admin)
        .await
        .unwrap();
    server.abort();
    let _ = server.await;
    provider.close().await;
    let restarted = Provider::connect(config(&app, &base)).await.unwrap();
    let session = restarted.authenticate("one").unwrap();
    assert_eq!(session.provision(create).await.unwrap(), direct);
    assert_eq!(
        session.show(&scope, "casefile", None).await.unwrap(),
        original
    );
    let recovered = session.provision(request("retry")).await.unwrap();
    assert_eq!(
        session.provision(request("retry")).await.unwrap(),
        recovered
    );
    assert_eq!(snapshot(&mut admin).await[0].as_array().unwrap().len(), 3);
    let mut daemon = tokio::process::Command::new(env!("CARGO_BIN_EXE_bpimd"))
        .env("BPIM_DATABASE_URL", &app)
        .env("BPIM_BASE_URL", &base)
        .env("BPIM_BIND", base.strip_prefix("http://").unwrap())
        .env(
            "BPIM_CREDENTIALS",
            json!({"alice":"one","bob":"two"}).to_string(),
        )
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Ok(r) = client.get(format!("{base}/health")).send().await {
                assert_eq!(r.status(), 200);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let cli = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_bpim"))
            .env("BPIM_BASE_URL", &base)
            .env("BPIM_TOKEN", "one")
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    assert_eq!(cli(&["list"]), json!(session.list().await.unwrap()));
    assert_eq!(cli(&["open", &direct.id.0.to_string()]), json!(direct));
    assert_eq!(
        cli(&["create", "--title", "Alice case", "--request-id", "shared"]),
        json!(direct)
    );
    assert_eq!(
        cli(&["show", &direct.id.0.to_string(), "--scope", &direct.address]),
        json!(original)
    );
    let rejected = Command::new(env!("CARGO_BIN_EXE_bpim"))
        .env("BPIM_BASE_URL", &base)
        .env("BPIM_TOKEN", "secret-sentinel")
        .arg("list")
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&rejected.stderr).contains("secret-sentinel"));
    daemon.kill().await.unwrap();
    restarted.close().await;
}

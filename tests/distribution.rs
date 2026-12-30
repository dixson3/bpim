//! Run the installed programs with no executable search path, from a temporary cwd.
mod support;
use bpim::{bootstrap, install};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::Write,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};
use support::Cluster;
const SECRET: &str = "distribution-test-private-token";

fn program(name: &str, dir: &Path) -> Command {
    let executable = if let Some(prefix) = env::var_os("BPIM_INSTALL_ROOT") {
        PathBuf::from(prefix).join("bin").join(name)
    } else {
        PathBuf::from(match name {
            "bpim" => env!("CARGO_BIN_EXE_bpim"),
            "bpimd" => env!("CARGO_BIN_EXE_bpimd"),
            _ => unreachable!(),
        })
    };
    let mut cmd = Command::new(executable);
    cmd.env_clear().env("PATH", dir).current_dir(dir);
    cmd
}
fn invoke(mut command: Command, stdin: &str, exit: i32) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !stdin.is_empty() {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    for stream in [&out.stdout, &out.stderr] {
        let msg = String::from_utf8_lossy(stream);
        for secret in [
            SECRET,
            "postgresql://",
            "Authorization:",
            "secret-invalid-input",
            "panicked at",
        ] {
            assert!(!msg.contains(secret), "process disclosed protected data");
        }
    }
    assert_eq!(
        out.status.code(),
        Some(exit),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    if exit == 0 {
        assert!(out.stderr.is_empty());
    } else {
        assert!(out.stdout.is_empty() && !out.stderr.is_empty());
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn installed_programs() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    let db = Cluster::start().await;
    for (role, operation) in [("postgres", "bootstrap"), ("bpim_installer", "install")] {
        let mut cmd = program("bpim", dir);
        cmd.env("BPIM_DATABASE_URL", db.url(role)).arg(operation);
        invoke(cmd, "", 0);
    }
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let origin = format!("http://{port}");
    let root = tempfile::tempdir().unwrap();
    let secrets = tempfile::tempdir().unwrap();
    let key = secrets.path().join("key");
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(secrets.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(&key, [11u8; 32]).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let mut service = tokio::process::Command::from(program("bpimd", dir));
    let mut child = service
        .kill_on_drop(true)
        .env("BPIM_DATABASE_URL", db.url("bpim_app"))
        .env("BPIM_ARCHIVE_ROOT", root.path())
        .env("BPIM_ARCHIVE_KEY_FILE", &key)
        .env("BPIM_BIND", port.to_string())
        .env("BPIM_BASE_URL", &origin)
        .env("BPIM_CREDENTIALS", json!({"operator":SECRET}).to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(12), async {
        while tokio::net::TcpStream::connect(port).await.is_err() {
            assert!(child.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let cli = |args: &[&str]| {
        let mut cmd = program("bpim", dir);
        cmd.env("BPIM_BASE_URL", &origin)
            .env("BPIM_TOKEN", SECRET)
            .args(args);
        cmd
    };
    let run = |args: &[&str], stdin: &str| -> Value {
        serde_json::from_slice(&invoke(cli(args), stdin, 0).stdout).unwrap()
    };
    let case = run(
        &["create", "--request-id", "outside", "--title", "Outside"],
        "",
    );
    let id = case["id"].as_str().unwrap();
    assert_eq!(case, run(&["open", id], ""));
    assert_eq!(run(&["list"], "")[0], case);
    let operation = [
        "workflow",
        id,
        "put-revision",
        "--generation",
        "1",
        "--request-id",
        "write",
    ];
    let data = json!({"id":"input","kind":"input","body":{"preserve":"literal"}}).to_string();
    let pin = run(&operation, &data);
    fs::write(dir.join("body.json"), &data).unwrap();
    let mut file = operation.to_vec();
    file.extend(["--data-file", "body.json"]);
    assert_eq!(run(&file, ""), pin);
    assert_eq!(
        run(&["show", id, "input"], "")["body"]["preserve"],
        "literal"
    );
    invoke(cli(&operation), "{secret-invalid-input", 1);
    invoke(cli(&["invalid-secret-invalid-input"]), "", 2);
    let mut denied = cli(&["list"]);
    denied.env("BPIM_TOKEN", "secret-invalid-input");
    invoke(denied, "", 1);
    invoke(cli(&["open", "secret-invalid-input"]), "", 2);
    let mut bad = program("bpimd", dir);
    bad.env("BPIM_CREDENTIALS", SECRET)
        .env("BPIM_DATABASE_URL", db.url("bpim_app"))
        .env("BPIM_BASE_URL", &origin);
    invoke(bad, "", 1);
    let scope = case["address"]
        .as_str()
        .unwrap()
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap();
    let lifecycle = |op: &str, mut body: Value| {
        body["scope_id"] = json!(scope);
        run(
            &["workflow", id, op, "--generation", "1", "--request-id", op],
            &body.to_string(),
        )
    };
    lifecycle("close", json!({"decision":"preserve"}));
    let cut = lifecycle("seal", json!({}))["cut"].as_i64().unwrap();
    let catalog = lifecycle("export", json!({"cut":cut}));
    let digest = catalog["public_digest"].as_str().unwrap();
    let bundle = fs::read_dir(root.path().join("bundles"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::rename(bundle.join("inspection"), dir.join("inspection")).unwrap();
    child.kill().await.unwrap();
    let output = child.wait_with_output().await.unwrap();
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
    assert!(tokio::net::TcpStream::connect(port).await.is_err());
    assert_removed(db);
    root.close().unwrap();
    secrets.close().unwrap();
    let inspect = |digest: &str| {
        let mut cmd = program("bpim", dir);
        cmd.args(["inspect", "inspection", "--expected-digest", digest]);
        cmd
    };
    let public = invoke(inspect(digest), "", 0);
    assert!(
        serde_json::from_slice::<Value>(&public.stdout)
            .unwrap()
            .is_object()
    );
    invoke(inspect(&"0".repeat(64)), "", 1);
}

fn assert_removed(db: Cluster) {
    let name = db.name().to_owned();
    let socket = db.path().to_owned();
    drop(db);
    assert!(!socket.exists());
    assert_eq!(
        Command::new("podman")
            .args(["container", "exists", &name])
            .status()
            .unwrap()
            .code(),
        Some(1)
    );
}

#[tokio::test]
async fn cleanup_on_early_return() {
    let db = Cluster::start().await;
    let name = db.name().to_owned();
    let socket = db.path().to_owned();
    let work = tempfile::tempdir().unwrap();
    let path = work.path().to_owned();
    // An invalid server config exercises the same error path as a failed run.
    let fail = |db: Cluster, work: tempfile::TempDir| -> std::io::Result<()> {
        let mut invalid = program("bpimd", work.path());
        invalid.env("BPIM_DATABASE_URL", db.url("bpim_app"));
        if invalid.output()?.status.success() {
            return Ok(());
        }
        Err(std::io::Error::other("startup failure"))
    };
    assert!(fail(db, work).is_err());
    assert!(!path.exists() && !socket.exists());
    assert_eq!(
        Command::new("podman")
            .args(["container", "exists", &name])
            .status()
            .unwrap()
            .code(),
        Some(1)
    );
}

#[tokio::test]
async fn external_archive_consumer() {
    let work = tempfile::tempdir().unwrap();
    let mut consumer = if let Some(bin) = env::var_os("BPIM_EXTERNAL_CONSUMER") {
        let mut cmd = tokio::process::Command::new(bin);
        cmd.env_clear()
            .env("PATH", work.path())
            .current_dir(work.path());
        cmd
    } else {
        let mut cmd = tokio::process::Command::new(env!("CARGO"));
        cmd.args([
            "run",
            "--quiet",
            "--offline",
            "--locked",
            "--example",
            "archive",
        ]);
        cmd
    };
    let mut clusters = Vec::new();
    for site in ["SOURCE", "FIRST", "SECOND"] {
        let db = Cluster::start().await;
        bootstrap(&db.url("postgres")).await.unwrap();
        install(&db.url("bpim_installer")).await.unwrap();
        for (op, user) in [
            ("APP", "bpim_app"),
            ("VERIFY", "bpim_verifier"),
            ("IMPORT", "bpim_importer"),
        ] {
            if (site, op) != ("SOURCE", "IMPORT") && (site, op) != ("SECOND", "VERIFY") {
                consumer.env(format!("BPIM_{site}_{op}_URL"), db.url(user));
            }
        }
        clusters.push(db);
    }
    let result = consumer
        .env("TMPDIR", work.path())
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let measurement: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(measurement["destinations"].as_array().unwrap().len(), 2);
    assert!(measurement["elapsed_us"].as_u64().unwrap() > 0);
    assert_eq!(measurement["rows"]["journal"], measurement["cut"]);
    assert_eq!(measurement["rows"]["blobs"], 1);
    println!("{measurement}");
    assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
}

// An abruptly terminated test bypasses Cluster::drop. The Podman supervisor must
// remove the database even when the test binary cannot execute cleanup code.
#[tokio::test]
async fn bounded_cluster_after_kill() {
    if let Some(marker) = env::var_os("BPIM_TIMEOUT_PROBE") {
        let fixture = Cluster::with_lifetime(8).await;
        fs::write(marker, fixture.name()).unwrap();
        std::future::pending::<()>().await;
        drop(fixture);
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let marker = scratch.path().join("started");
    let mut probe = tokio::process::Command::new(env::current_exe().unwrap())
        .args(["--exact", "bounded_cluster_after_kill"])
        .env("TMPDIR", scratch.path())
        .env("BPIM_TIMEOUT_PROBE", &marker)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let name = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(name) = fs::read_to_string(&marker)
                && name.len() == 41
            {
                break name;
            }
            assert!(
                probe.try_wait().unwrap().is_none(),
                "cluster child failed before startup"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    let present = || {
        Command::new("podman")
            .args(["container", "exists", &name])
            .status()
            .unwrap()
            .code()
    };
    assert_eq!(present(), Some(0));
    probe.kill().await.unwrap();
    tokio::time::timeout(Duration::from_secs(25), async {
        while present() == Some(0) {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("Podman failed to bound an orphan cluster");
    assert_eq!(present(), Some(1));
    let path = scratch.path().to_owned();
    scratch.close().unwrap();
    assert!(!path.exists());
}

use bpim::{CaseId, Client, Error, Provision, bootstrap, install};
use clap::Parser;
use std::env;
use uuid::Uuid;

#[derive(Parser)]
#[command(version)]
struct Args {
    #[arg(long)]
    url: Option<String>,
    #[command(subcommand)]
    command: Command,
}
#[derive(clap::Subcommand)]
enum Command {
    /// Query the isolated destination with the import login, before admission.
    DestinationId,
    /// Install from local media with BPIM_IMPORT_DATABASE_URL. Does not contact a source.
    ImportCase {
        #[arg(long)]
        request: std::path::PathBuf,
        #[arg(long)]
        package: std::path::PathBuf,
    },
    /// Compare two locked installations with separate verifier credentials.
    VerifyRestore {
        #[arg(long)]
        request: std::path::PathBuf,
    },
    /// Check a copied inspection directory without the service or database.
    Inspect {
        directory: std::path::PathBuf,
        #[arg(long)]
        expected_digest: Option<String>,
    },
    /// Restore registered bytes from a protected backup using the storage role.
    RepairBlob {
        #[arg(long)]
        request: std::path::PathBuf,
        #[arg(long)]
        backup: std::path::PathBuf,
    },
    Bootstrap,
    Install,
    Create {
        #[arg(long)]
        title: String,
        #[arg(long)]
        request_id: String,
    },
    List,
    Open {
        case_id: Uuid,
    },
    /// Allocate an isolated ordinary resource scope as a configured human.
    CreateScope {
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        policy: Option<std::path::PathBuf>,
    },
    Candidates,
    Ready {
        case_id: Uuid,
    },
    DefinitionProfile {
        case_id: Uuid,
    },
    ValidateDefinition {
        case_id: Uuid,
        #[arg(long)]
        data_file: Option<std::path::PathBuf>,
    },
    Workflow {
        case_id: Uuid,
        operation: String,
        #[arg(long)]
        generation: i32,
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        data_file: Option<std::path::PathBuf>,
    },
    Show {
        case_id: Uuid,
        #[arg(default_value = "casefile")]
        resource_id: String,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        revision: Option<Uuid>,
    },
}

fn arguments<T: serde::de::DeserializeOwned>(path: Option<std::path::PathBuf>) -> Result<T, Error> {
    use std::io::Read;
    let mut data = vec![];
    let source: Box<dyn Read> = match path {
        Some(p) => Box::new(std::fs::File::open(p).map_err(|_| Error::Invalid)?),
        None => Box::new(std::io::stdin()),
    };
    source
        .take(6 * 1024 * 1024 + 1)
        .read_to_end(&mut data)
        .map_err(|_| Error::Invalid)?;
    if data.len() > 6 * 1024 * 1024 {
        return Err(Error::Invalid);
    }
    serde_json::from_slice(&data).map_err(|_| Error::Malformed)
}
fn setting(key: &str) -> Result<String, Error> {
    env::var(key).map_err(|_| Error::Invalid)
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let Args { url, command } = Args::try_parse().unwrap_or_else(|e| {
        if e.use_stderr() {
            eprintln!("Invalid arguments. See bpim --help");
            std::process::exit(2)
        }
        e.exit()
    });
    match command {
        Command::DestinationId => {
            let identity =
                bpim::archive::restore::installation_id(&setting("BPIM_IMPORT_DATABASE_URL")?)
                    .await?;
            println!("{}", serde_json::json!({"installation":identity}));
            return Ok(());
        }
        Command::ImportCase { request, package } => {
            let spec =
                serde_json::from_value(arguments(Some(request))?).map_err(|_| Error::Invalid)?;
            let result = bpim::archive::restore::import_package(
                &setting("BPIM_IMPORT_DATABASE_URL")?,
                &package,
                std::path::Path::new(&setting("BPIM_ARCHIVE_KEY_FILE")?),
                std::path::Path::new(&setting("BPIM_ARCHIVE_ROOT")?),
                &spec,
            )
            .await?;
            println!(
                "{}",
                serde_json::to_string(&result).map_err(|_| Error::Invalid)?
            );
            return Ok(());
        }
        Command::VerifyRestore { request } => {
            let spec =
                serde_json::from_value(arguments(Some(request))?).map_err(|_| Error::Invalid)?;
            let result = bpim::archive::restore::verify_restore(
                &setting("BPIM_VERIFY_SOURCE_URL")?,
                &setting("BPIM_VERIFY_DESTINATION_URL")?,
                std::path::Path::new(&setting("BPIM_ARCHIVE_ROOT")?),
                std::path::Path::new(&setting("BPIM_ARCHIVE_KEY_FILE")?),
                std::path::Path::new(&setting("BPIM_RESTORE_ROOT")?),
                &spec,
            )
            .await?;
            println!("{result}");
            return Ok(());
        }
        Command::Inspect {
            directory,
            expected_digest,
        } => {
            let manifest = bpim::archive::inspect(&directory, expected_digest.as_deref())?;
            println!(
                "{}",
                serde_json::to_string(&manifest).map_err(|_| Error::Invalid)?
            );
            return Ok(());
        }
        Command::RepairBlob { request, backup } => {
            let repair: bpim::archive::Repair =
                serde_json::from_value(arguments(Some(request))?).map_err(|_| Error::Invalid)?;
            return repair
                .restore_blob(
                    &setting("BPIM_DATABASE_URL")?,
                    std::path::Path::new(&setting("BPIM_ARCHIVE_ROOT")?),
                    &backup,
                )
                .await;
        }
        Command::Bootstrap => return bootstrap(&setting("BPIM_DATABASE_URL")?).await,
        Command::Install => return install(&setting("BPIM_DATABASE_URL")?).await,
        _ => {}
    }
    let base = url
        .or_else(|| env::var("BPIM_BASE_URL").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8000".into());
    let client = Client::new(&base, setting("BPIM_TOKEN")?)?;
    let output = match command {
        Command::CreateScope { request_id, policy } => {
            let config = match policy {
                Some(file) => arguments(Some(file))?,
                None => bpim::ScopePolicy::default(),
            };
            serde_json::to_string(&client.provision_scope(&request_id, config).await?)
        }
        Command::Candidates => serde_json::to_string(&client.candidates().await?),
        Command::Ready { case_id } => {
            serde_json::to_string(&client.ready(&client.open(&CaseId(case_id)).await?).await?)
        }
        Command::DefinitionProfile { case_id } => serde_json::to_string(
            &client
                .definition_profile(&client.open(&CaseId(case_id)).await?)
                .await?,
        ),
        Command::ValidateDefinition { case_id, data_file } => serde_json::to_string(
            &client
                .validate_definition(
                    &client.open(&CaseId(case_id)).await?,
                    &arguments(data_file)?,
                )
                .await?,
        ),
        Command::Workflow {
            case_id,
            generation,
            operation,
            request_id,
            data_file,
        } => {
            let mut case = client.open(&CaseId(case_id)).await?;
            case.generation = generation;
            serde_json::to_string(
                &client
                    .workflow(&case, &operation, &request_id, arguments(data_file)?)
                    .await?,
            )
        }
        Command::Create { title, request_id } => serde_json::to_string(
            &client
                .provision(&Provision {
                    key: request_id,
                    title,
                })
                .await?,
        ),
        Command::List => serde_json::to_string(&client.list().await?),
        Command::Open { case_id } => serde_json::to_string(&client.open(&CaseId(case_id)).await?),
        Command::Show {
            case_id,
            resource_id,
            scope,
            revision,
        } => {
            let case = client.open(&CaseId(case_id)).await?;
            if scope.is_some_and(|s| s != case.address) {
                return Err(Error::Invalid);
            }
            serde_json::to_string(&client.show(&case.address, &resource_id, revision).await?)
        }
        _ => unreachable!(),
    };
    println!("{}", output.map_err(|_| Error::Malformed)?);
    Ok(())
}

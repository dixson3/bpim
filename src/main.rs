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
        Command::Bootstrap => return bootstrap(&setting("BPIM_DATABASE_URL")?).await,
        Command::Install => return install(&setting("BPIM_DATABASE_URL")?).await,
        _ => {}
    }
    let base = url
        .or_else(|| env::var("BPIM_BASE_URL").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8000".into());
    let client = Client::new(&base, setting("BPIM_TOKEN")?)?;
    let output = match command {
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

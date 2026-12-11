mod activate;
mod derive;
mod envelope;
mod export;
mod files;
mod inventory;
mod repository;

use std::{
    fs::{self, OpenOptions},
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};

use crate::{
    inventory::Inventory,
    repository::{Repository, SecretPath},
};

#[derive(Parser)]
#[command(
    version,
    about = "Deterministic NixOS secrets backed by post-quantum age"
)]
struct Cli {
    #[arg(long, global = true, default_value = ".")]
    flake: String,
    #[arg(long, global = true, conflicts_with = "flake")]
    inventory: Option<PathBuf>,
    #[arg(long, global = true, default_value = "secrets")]
    secrets_dir: PathBuf,
    /// Use this age identity file instead of the default config identity.
    #[arg(short = 'i', long, global = true)]
    identity: Vec<PathBuf>,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Reconcile the repository with the declared inventory.
    Update {
        /// Apply the displayed update without prompting.
        #[arg(long)]
        yes: bool,
    },
    /// Edit a declared prompt secret using VISUAL or EDITOR.
    Edit {
        file: PathBuf,
        /// Read new contents from a private file or '-' for stdin.
        #[arg(long)]
        from: Option<PathBuf>,
    },
    /// Export the secret identified by an .age path to a private file or pipe.
    Export {
        file: PathBuf,
        /// Export a named secret from the scope of an existing seed.age file.
        secret: Option<String>,
        #[arg(long, default_value = "-")]
        output: PathBuf,
        /// Require the output file to be on tmpfs.
        #[arg(long)]
        tmpfs: bool,
    },
    /// Write the encrypted payload without its age recipient header.
    Payload { file: PathBuf },
    #[command(hide = true)]
    Activate {
        manifest: PathBuf,
        #[arg(long)]
        early: bool,
    },
    #[command(hide = true)]
    Cleanup { manifest: PathBuf },
    #[command(hide = true)]
    DeriveFile {
        hostname: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        generator: String,
        #[arg(long)]
        seed_file: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
}

fn main() -> Result<()> {
    run(Cli::parse())
}

fn run(cli: Cli) -> Result<()> {
    match &cli.action {
        Action::Update { yes } => {
            let repository = Repository::open(&cli.secrets_dir, &cli.identity)?;
            let inventory = inventory(&cli)?;
            let plan = repository.plan_update(&inventory)?;
            if plan.is_empty() {
                return Ok(());
            }
            plan.show();
            if !yes {
                confirm_changes()?;
            }
            repository.apply_update(plan)
        }
        Action::Edit { file, from } => {
            let file = file
                .canonicalize()
                .with_context(|| format!("opening {}", file.display()))?;
            let secret = SecretPath::from_file(&file)?;
            Repository::open(repository_dir(&file), &cli.identity)?.edit(
                &inventory(&cli)?,
                secret,
                from.as_deref(),
            )
        }
        Action::Export {
            file,
            secret,
            output,
            tmpfs,
        } => export::export(&cli, file, secret.as_deref(), output, *tmpfs),
        Action::Payload { file } => {
            io::stdout().write_all(envelope::payload(&fs::read(file)?)?)?;
            Ok(())
        }
        Action::Activate { manifest, early } => {
            activate::install(serde_json::from_reader(fs::File::open(manifest)?)?, *early)
        }
        Action::Cleanup { manifest } => {
            activate::cleanup(serde_json::from_reader(fs::File::open(manifest)?)?)
        }
        Action::DeriveFile {
            hostname,
            name,
            generator,
            seed_file,
            output,
        } => {
            inventory::component(hostname)?;
            let seed = files::local_seed(seed_file)?;
            inventory::component(name)?;
            let generator = serde_json::from_str(generator)?;
            let key = derive::generate(&seed, derive::host_scope(hostname), name, &generator)?;
            files::write_private(output, &key.private, true, false)
        }
    }
}

fn confirm_changes() -> Result<()> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("repository changes require confirmation")?;
    write!(tty, "Apply all repository changes? [y/N] ")?;
    tty.flush()?;
    let mut answer = String::new();
    io::BufReader::new(tty).read_line(&mut answer)?;
    ensure!(
        answer.trim().eq_ignore_ascii_case("y"),
        "repository changes declined"
    );
    Ok(())
}

fn inventory(cli: &Cli) -> Result<Inventory> {
    let bytes = match &cli.inventory {
        Some(path) => fs::read(path)?,
        None => {
            let output = Command::new("nix")
                .args([
                    "eval",
                    "--json",
                    &format!("{}#.", cli.flake),
                    "--apply",
                    r#"flake: {
                      version = 1;
                      hosts = builtins.mapAttrs (_: machine: machine.config.agensec.inventory or null)
                        (flake.nixosConfigurations or {});
                      collections = flake.agensecCollections or {};
                    }"#,
                ])
                .stderr(std::process::Stdio::inherit())
                .output()
                .context("running nix eval")?;
            ensure!(output.status.success(), "nix eval failed");
            output.stdout
        }
    };
    Inventory::parse(&bytes)
}

fn repository_dir(file: &Path) -> &Path {
    files::parent_dir(files::parent_dir(file))
}

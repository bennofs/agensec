use std::{
    fs,
    io::{self, IsTerminal, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use zeroize::Zeroizing;

use crate::{Cli, Repository, SecretPath, derive, envelope, files, inventory, repository_dir};

enum ExportedSecret {
    Seed(derive::Seed),
    Bytes(Zeroizing<Vec<u8>>),
}

pub(super) fn export(
    cli: &Cli,
    file: &Path,
    name: Option<&str>,
    output: &Path,
    tmpfs: bool,
) -> Result<()> {
    let source = file
        .canonicalize()
        .with_context(|| format!("opening {}", file.display()))?;
    let input = SecretPath::from_file(&source)?;
    let secret = if let Some(name) = name {
        ensure!(
            input.name == inventory::SEED_NAME,
            "a separate secret name requires a seed.age file"
        );
        inventory::component(name)?;
        SecretPath { name, ..input }
    } else {
        input
    };
    let requested = source.with_file_name(format!("{}.age", secret.name));
    let encrypted = if secret.name == input.name {
        Some(source.clone())
    } else {
        match requested.canonicalize() {
            Ok(path) => Some(path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", requested.display()));
            }
        }
    };
    let pipe = output == Path::new("-");
    if pipe {
        ensure!(!tmpfs, "--tmpfs requires an output file");
        ensure!(
            !io::stdout().is_terminal(),
            "pipe the secret to a program or use a private output file"
        );
    } else {
        let destination = if output.try_exists()? {
            output.canonicalize()?
        } else {
            std::path::absolute(output)?
        };
        ensure!(
            destination != source
                && destination != requested
                && encrypted.as_ref() != Some(&destination),
            "refusing to write plaintext over an encrypted secret path"
        );
    }
    let exported = if let Some(path) = encrypted {
        let identities = envelope::identities(&cli.identity)?;
        let data = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        if secret.name == inventory::SEED_NAME
            || path.file_name().is_some_and(|name| name == "seed.age")
        {
            ExportedSecret::Seed(envelope::decrypt_seed(&data, &identities)?)
        } else {
            ExportedSecret::Bytes(envelope::decrypt(&data, &identities)?)
        }
    } else {
        let repository = Repository::open(repository_dir(&source), &cli.identity)?;
        ExportedSecret::Bytes(repository.export_derived(&inventory(cli)?, secret)?)
    };
    if pipe {
        let bytes: &[u8] = match &exported {
            ExportedSecret::Seed(seed) => seed.as_ref(),
            ExportedSecret::Bytes(bytes) => bytes,
        };
        return Ok(io::stdout().write_all(bytes)?);
    }
    match exported {
        ExportedSecret::Seed(seed) => files::write_seed(output, &seed, tmpfs),
        ExportedSecret::Bytes(bytes) => {
            if tmpfs {
                files::require_tmpfs(files::parent_dir(output))?;
            }
            files::write(output, &bytes, 0o600)
        }
    }
}

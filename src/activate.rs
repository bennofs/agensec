use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use nix::unistd::{Gid, Group, Uid, User, fchown, geteuid};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    derive::{self, Generator, Seed},
    envelope, files, inventory,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    hostname: String,
    seed_file: PathBuf,
    runtime_dir: PathBuf,
    secrets_path: PathBuf,
    users_path: PathBuf,
    #[serde(default = "default_keep_generations")]
    keep_generations: usize,
    identity_name: String,
    identity_generator: Generator,
    secrets: BTreeMap<String, Secret>,
    templates: BTreeMap<String, Template>,
}

fn default_keep_generations() -> usize {
    2
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Secret {
    name: String,
    collection: Option<String>,
    generator: Generator,
    source: Option<PathBuf>,
    encrypted_seed: Option<PathBuf>,
    #[serde(flatten)]
    access: Access,
    needed_for_users: bool,
}

#[derive(Deserialize)]
struct Template {
    content: String,
    placeholders: BTreeMap<String, String>,
    #[serde(flatten)]
    access: Access,
}

#[derive(Deserialize)]
struct Access {
    owner: String,
    group: String,
    mode: String,
}

pub fn install(manifest: Manifest, early: bool) -> Result<()> {
    inventory::component(&manifest.hostname)?;
    if early
        && !manifest
            .secrets
            .values()
            .any(|secret| secret.needed_for_users)
    {
        return Ok(());
    }
    let local_seed = files::local_seed(&manifest.seed_file)?;
    let local_scope = derive::host_scope(&manifest.hostname);
    let identity = derive::age_identity(
        &local_seed,
        local_scope,
        &manifest.identity_name,
        &manifest.identity_generator,
    )?;
    let identities: envelope::Identities = vec![Box::new(identity)];
    let dir = std::path::absolute(&manifest.runtime_dir)?;
    let lock = lock_runtime_dir(&dir, true)?;
    lock.set_permissions(fs::Permissions::from_mode(0o751))?;
    let phase = if early { "users" } else { "secrets" };
    let stage = files::private_tempdir()
        .prefix(&format!(".{phase}-"))
        .tempdir_in(&dir)?;
    write_secrets(&manifest, stage.path(), early, &local_seed, &identities)?;
    if !early {
        render_templates(&manifest, stage.path())?;
    }
    let link = if early {
        &manifest.users_path
    } else {
        &manifest.secrets_path
    };
    publish_generation(stage, link)
}

fn lock_runtime_dir(dir: &Path, create: bool) -> Result<fs::File> {
    let lock = files::secure_dir(dir, create, false)?;
    let metadata = lock.metadata()?;
    ensure!(
        metadata.uid() == geteuid().as_raw() && metadata.mode() & 0o022 == 0,
        "generation directory must be owned by the caller and protected against writes by others"
    );
    lock.lock()?;
    Ok(lock)
}

pub fn cleanup(manifest: Manifest) -> Result<()> {
    if manifest.keep_generations == 0 {
        return Ok(());
    }
    let dir = std::path::absolute(&manifest.runtime_dir)?;
    let _lock = lock_runtime_dir(&dir, false)?;
    for (phase, link) in [
        ("users", &manifest.users_path),
        ("secrets", &manifest.secrets_path),
    ] {
        let current = match fs::read_link(link) {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).with_context(|| format!("reading {}", link.display())),
        };
        let prefix = format!(".{phase}-");
        ensure!(
            current.parent() == Some(dir.as_path())
                && current
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(&prefix))
                && current.symlink_metadata()?.is_dir(),
            "{} does not point to a {phase} generation",
            link.display()
        );
        let previous = fs::read_link(current.join(".previous")).ok();
        prune_generations(
            &dir,
            &prefix,
            &current,
            previous.as_deref(),
            manifest.keep_generations - 1,
        )?;
    }
    Ok(())
}

fn write_secrets(
    manifest: &Manifest,
    stage: &Path,
    early: bool,
    local_seed: &Seed,
    identities: &envelope::Identities,
) -> Result<()> {
    let local_scope = derive::host_scope(&manifest.hostname);
    let mut seeds = BTreeMap::<&Path, Seed>::new();
    for (alias, secret) in &manifest.secrets {
        if early != secret.needed_for_users {
            continue;
        }
        inventory::component(alias)?;
        ensure!(alias != "rendered", "reserved secret alias {alias}");
        inventory::component(&secret.name)?;
        if early {
            ensure!(
                secret.access.owner == "root" && secret.access.group == "root",
                "early secrets must be owned by root"
            );
            ensure!(
                u32::from_str_radix(&secret.access.mode, 8)? & 0o077 == 0,
                "early secrets must be root-only"
            );
        }
        let private = if secret.generator.is_prompt() {
            let path = secret
                .source
                .as_ref()
                .with_context(|| format!("missing encrypted secret {alias}; run agensec update"))?;
            envelope::decrypt(&fs::read(path)?, identities)
                .with_context(|| format!("decrypting {alias}"))?
        } else {
            let (scope, seed) = if let Some(owner) = &secret.collection {
                inventory::component(owner)?;
                let path = secret
                    .encrypted_seed
                    .as_deref()
                    .with_context(|| format!("missing seed for {alias}; run agensec update"))?;
                if !seeds.contains_key(path) {
                    let seed = envelope::decrypt_seed(&fs::read(path)?, identities)
                        .with_context(|| format!("decrypting seed for {alias}"))?;
                    seeds.insert(path, seed);
                }
                (
                    derive::Scope {
                        kind: derive::ScopeKind::Collection,
                        owner,
                    },
                    &seeds[path],
                )
            } else {
                (local_scope, local_seed)
            };
            derive::generate(seed, scope, &secret.name, &secret.generator)?.private
        };
        secret.access.write(&stage.join(alias), &private)?;
    }
    Ok(())
}

fn render_templates(manifest: &Manifest, stage: &Path) -> Result<()> {
    let rendered = stage.join("rendered");
    fs::create_dir(&rendered)?;
    fs::set_permissions(&rendered, fs::Permissions::from_mode(0o751))?;
    for (name, template) in &manifest.templates {
        inventory::component(name)?;
        let mut values = BTreeMap::new();
        for (secret, placeholder) in &template.placeholders {
            let specification = manifest
                .secrets
                .get(secret)
                .context("unknown template secret")?;
            let path = if specification.needed_for_users {
                manifest.users_path.join(secret)
            } else {
                stage.join(secret)
            };
            let value = Zeroizing::new(
                fs::read_to_string(path)
                    .with_context(|| format!("reading UTF-8 template secret {secret}"))?,
            );
            ensure!(!placeholder.is_empty(), "empty template placeholder");
            values.insert(placeholder.as_str(), value);
        }
        // Replace placeholders in a single pass so substituted secrets are never interpreted as template text.
        let mut output = Zeroizing::new(String::new());
        let mut text = template.content.as_str();
        while let Some((offset, placeholder, value)) = values
            .iter()
            .filter_map(|(placeholder, value)| {
                text.find(*placeholder)
                    .map(|offset| (offset, *placeholder, value))
            })
            .min_by_key(|(offset, _, _)| *offset)
        {
            output.push_str(&text[..offset]);
            output.push_str(value);
            text = &text[offset + placeholder.len()..];
        }
        output.push_str(text);
        template
            .access
            .write(&rendered.join(name), output.as_bytes())?;
    }
    Ok(())
}

fn publish_generation(stage: tempfile::TempDir, link: &Path) -> Result<()> {
    let link = std::path::absolute(link)?;
    let parent = files::parent_dir(&link);
    files::secure_dir(parent, false, false)?;
    if let Ok(previous) = fs::read_link(&link) {
        symlink(previous, stage.path().join(".previous"))?;
    }
    let temp_link = files::private_tempdir().tempdir_in(parent)?;
    let next = temp_link.path().join("next");
    symlink(stage.path(), &next)?;
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o751))?;
    fs::rename(&next, &link)?;
    let _ = stage.keep();
    Ok(())
}

fn prune_generations(
    dir: &Path,
    prefix: &str,
    current: &Path,
    previous: Option<&Path>,
    keep_old: usize,
) -> Result<()> {
    let mut generations = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path != current
            && entry.file_name().to_string_lossy().starts_with(prefix)
            && entry.file_type()?.is_dir()
        {
            generations.push((
                previous == Some(path.as_path()),
                entry.metadata()?.modified()?,
                path,
            ));
        }
    }
    // Keep the previous symlink target first, even if directory timestamps tie.
    generations.sort_unstable_by(|a, b| b.cmp(a));
    for (_, _, path) in generations.into_iter().skip(keep_old) {
        fs::remove_dir_all(&path)
            .with_context(|| format!("pruning generation {}", path.display()))?;
    }
    Ok(())
}

impl Access {
    fn write(&self, path: &Path, contents: &[u8]) -> Result<()> {
        let mode = u32::from_str_radix(&self.mode, 8)?;
        ensure!(mode <= 0o777, "invalid file mode {}", self.mode);
        let uid = if self.owner == "root" {
            Uid::from_raw(0)
        } else {
            User::from_name(&self.owner)?
                .with_context(|| format!("unknown user {}", self.owner))?
                .uid
        };
        let gid = if self.group == "root" {
            Gid::from_raw(0)
        } else {
            Group::from_name(&self.group)?
                .with_context(|| format!("unknown group {}", self.group))?
                .gid
        };
        let file = files::stage(files::parent_dir(path), contents, 0o600)?;
        fchown(file.as_file(), Some(uid), Some(gid))?;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
        file.as_file().sync_all()?;
        file.persist(path)
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

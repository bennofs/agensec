use std::{
    collections::BTreeMap,
    fs::{self, File},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use nix::unistd::{Gid, Group, Uid, User, chown};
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
    identity_name: String,
    identity_generator: Generator,
    secrets: BTreeMap<String, Secret>,
    templates: BTreeMap<String, Template>,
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
    let dir = &manifest.runtime_dir;
    fs::create_dir_all(dir)?;
    ensure!(
        dir.symlink_metadata()?.is_dir(),
        "generation directory must be a real directory"
    );
    fs::set_permissions(dir, fs::Permissions::from_mode(0o751))?;
    let lock = File::open(dir)?;
    lock.lock()?;
    let phase = if early { "users" } else { "secrets" };
    let stage = tempfile::Builder::new()
        .prefix(&format!(".{phase}-"))
        .tempdir_in(dir)?;
    write_secrets(&manifest, stage.path(), early, &local_seed, &identities)?;
    if !early {
        render_templates(&manifest, stage.path())?;
    }
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o751))?;
    let link = if early {
        &manifest.users_path
    } else {
        &manifest.secrets_path
    };
    publish_generation(stage, link, dir, phase)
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

fn publish_generation(
    stage: tempfile::TempDir,
    link: &Path,
    dir: &Path,
    phase: &str,
) -> Result<()> {
    let previous = fs::read_link(link).ok();
    let parent = link.parent().context("missing symlink parent")?;
    let temp_link = tempfile::tempdir_in(parent)?;
    let next = temp_link.path().join("next");
    symlink(stage.path(), &next)?;
    fs::rename(&next, link)?;
    let _ = stage.keep();
    if let Some(previous) = previous
        && previous.parent() == Some(dir)
        && previous
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(&format!(".{phase}-")))
    {
        fs::remove_dir_all(previous)?;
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
        files::write(path, contents, 0o600)?;
        chown(path, Some(uid), Some(gid))?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        Ok(())
    }
}

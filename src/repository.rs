use std::{
    collections::BTreeMap,
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    derive::{self, Generator, Scope, ScopeKind, Seed},
    envelope::{self, Identities},
    files,
    inventory::{self, Host, Inventory},
};

pub struct Repository<'a> {
    dir: &'a Path,
    identities: Identities,
    _lock: File,
}

#[derive(Clone, Copy)]
pub struct SecretPath<'a> {
    pub scope: Scope<'a>,
    pub name: &'a str,
}

impl<'a> SecretPath<'a> {
    pub fn from_file(path: &'a Path) -> Result<Self> {
        ensure!(
            path.extension().is_some_and(|ext| ext == "age"),
            "expected a .age file"
        );
        Self::from_record(path)
    }

    fn from_record(path: &'a Path) -> Result<Self> {
        let name = path
            .file_stem()
            .and_then(|name| name.to_str())
            .context("expected a UTF-8 secret name")?;
        let directory = path
            .parent()
            .and_then(Path::file_name)
            .and_then(|dir| dir.to_str())
            .context("expected a scope-owner directory")?;
        let (kind, owner) = directory
            .split_once('-')
            .context("expected a scope-owner directory")?;
        let kind = match kind {
            "host" => ScopeKind::Host,
            "collection" => ScopeKind::Collection,
            _ => anyhow::bail!("expected a host- or collection- directory"),
        };
        inventory::component(owner)?;
        inventory::component(name)?;
        Ok(Self {
            scope: Scope { kind, owner },
            name,
        })
    }

    fn seed(scope: Scope<'a>) -> Self {
        Self {
            scope,
            name: inventory::SEED_NAME,
        }
    }

    fn relative(self, extension: &str) -> PathBuf {
        PathBuf::from(format!("{}-{}", self.scope.kind, self.scope.owner))
            .join(format!("{}.{extension}", self.name))
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Metadata {
    recipients: Vec<String>,
    header_hash: String,
    payload_hash: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DerivedMetadata {
    // Derived secrets share their seed backup's ciphertext payload.
    payload_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generator: Option<Generator>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredMetadata {
    Encrypted(Metadata),
    Derived(DerivedMetadata),
}

pub struct UpdatePlan<'a> {
    updates: Vec<Update<'a>>,
}

impl UpdatePlan<'_> {
    pub fn is_empty(&self) -> bool {
        self.updates.is_empty()
    }

    pub fn show(&self) {
        for update in &self.updates {
            update.show();
        }
    }
}

enum Update<'a> {
    Seed(SecretPath<'a>, Vec<u8>, Vec<String>),
    Prompt(SecretPath<'a>, Vec<String>),
    Rewrap(SecretPath<'a>, Metadata, Option<Metadata>),
    Metadata(PathBuf, Vec<u8>),
    RemoveFile(PathBuf),
    RemoveDirectory(PathBuf),
}

impl<'a> Repository<'a> {
    pub fn open(dir: &'a Path, identity_paths: &[PathBuf]) -> Result<Self> {
        fs::create_dir_all(dir)?;
        // Lock the directory itself so parallel updates share a lock without a tracked sentinel.
        let lock = File::open(dir)?;
        lock.lock()?;
        Ok(Self {
            dir,
            identities: envelope::identities(identity_paths)?,
            _lock: lock,
        })
    }

    pub fn plan_update<'i>(&self, inventory: &'i Inventory) -> Result<UpdatePlan<'i>> {
        let mut public_keys = BTreeMap::new();
        let mut updates = Vec::new();
        for config in inventory.scope_configs() {
            let scope = config.id.scope();
            let backup = SecretPath::seed(scope);
            let existing_backup = files::optional(&self.path(backup, "age"))?;
            let payload_hash = existing_backup
                .as_deref()
                .map(|data| {
                    Ok::<_, anyhow::Error>(hex::encode(Sha256::digest(envelope::payload(data)?)))
                })
                .transpose()?;
            let mut seed = if existing_backup.is_none() {
                Some(derive::random_seed()?)
            } else {
                None
            };
            let mut host_identity = None;
            let recipients = inventory.recipients(config, |host| {
                let name = &host.config.id.owner;
                if let Some(key) = public_keys.get(name) {
                    return Ok(String::clone(key));
                }
                ensure!(
                    host.config.id == config.id,
                    "missing recipient for host {name}"
                );
                let metadata = self.derived_metadata(
                    SecretPath {
                        scope,
                        name: &host.identity,
                    },
                    &config.secrets[&host.identity],
                    payload_hash.as_deref(),
                    &mut seed,
                )?;
                let key = metadata
                    .public_key
                    .clone()
                    .context("missing host public key")?;
                envelope::recipient(&key)?;
                host_identity = Some((host.identity.clone(), metadata));
                public_keys.insert(name.clone(), key.clone());
                Ok(key)
            })?;
            let backup_meta = match self.plan_encrypted(backup, &recipients, &mut updates)? {
                Some(metadata) => metadata,
                None => {
                    let data = envelope::encrypt(
                        seed.as_ref().context("missing new seed")?.as_ref(),
                        &recipients,
                    )?;
                    let metadata = encrypted_metadata(&data, &recipients)?;
                    updates.push(Update::Seed(backup, data, recipients.clone()));
                    metadata
                }
            };
            for (name, generator) in &config.secrets {
                let secret = SecretPath { scope, name };
                if generator.is_prompt() {
                    if self
                        .plan_encrypted(secret, &recipients, &mut updates)?
                        .is_none()
                    {
                        updates.push(Update::Prompt(secret, recipients.clone()));
                    }
                } else {
                    ensure!(
                        !self.path(secret, "age").try_exists()?,
                        "encrypted file exists for derived secret {}",
                        secret.relative("age").display()
                    );
                    let path = self.path(secret, "json");
                    let mut metadata =
                        match host_identity.take_if(|(identity, _)| identity.as_str() == name) {
                            Some((_, metadata)) => metadata,
                            None => self.derived_metadata(
                                secret,
                                generator,
                                payload_hash.as_deref(),
                                &mut seed,
                            )?,
                        };
                    metadata.payload_hash.clone_from(&backup_meta.payload_hash);
                    let data = metadata_json(&metadata)?;
                    if files::optional(&path)?.as_deref() != Some(&data) {
                        updates.push(Update::Metadata(path, data));
                    }
                }
            }
        }
        self.plan_removals(inventory, &mut updates)?;
        Ok(UpdatePlan { updates })
    }

    pub fn apply_update(&self, plan: UpdatePlan<'_>) -> Result<()> {
        for update in plan.updates {
            match update {
                Update::Seed(secret, data, recipients) => {
                    self.record(secret, &data, &recipients)?;
                }
                Update::Prompt(secret, recipients) => {
                    let plaintext = editor(&[], secret.name)?;
                    self.record(
                        secret,
                        &envelope::encrypt(&plaintext, &recipients)?,
                        &recipients,
                    )?;
                }
                Update::Rewrap(secret, metadata, _) => {
                    let path = self.path(secret, "age");
                    let rewrapped =
                        envelope::rewrap(&fs::read(&path)?, &self.identities, &metadata.recipients)
                            .with_context(|| format!("rewrapping {}", path.display()))?;
                    self.record(secret, &rewrapped, &metadata.recipients)?;
                }
                Update::Metadata(path, data) => files::write(&path, &data, 0o644)?,
                Update::RemoveFile(path) => fs::remove_file(&path)
                    .with_context(|| format!("removing {}", path.display()))?,
                Update::RemoveDirectory(path) => {
                    fs::remove_dir(&path).with_context(|| format!("removing {}", path.display()))?
                }
            }
        }
        Ok(())
    }

    pub fn edit(
        &self,
        inventory: &Inventory,
        secret: SecretPath<'_>,
        from: Option<&Path>,
    ) -> Result<()> {
        let path = self.path(secret, "age");
        let config = inventory
            .scope_config(secret.scope)
            .filter(|config| {
                config
                    .secrets
                    .get(secret.name)
                    .is_some_and(|generator| generator.is_prompt())
            })
            .with_context(|| format!("{} is not a declared prompt secret", path.display()))?;
        let recipients = inventory.recipients(config, |host| self.host_recipient(host))?;
        let data = fs::read(&path).context("run update to initialize the secret")?;
        let metadata = self
            .metadata(secret)?
            .context("run update to restore recipient metadata")?;
        let payload = envelope::payload(&data)?;
        ensure!(
            metadata.header_hash
                == hex::encode(Sha256::digest(&data[..data.len() - payload.len()]))
                && metadata.payload_hash == hex::encode(Sha256::digest(payload)),
            "{} metadata does not match the age file; run update",
            path.display()
        );
        ensure!(
            metadata.recipients == recipients,
            "recipient list changed; run update before editing {}",
            path.display()
        );
        let plaintext = envelope::decrypt(&data, &self.identities)?;
        let edited = match from {
            Some(path) if path == Path::new("-") => {
                use std::io::Read;
                let mut bytes = Zeroizing::new(Vec::new());
                io::stdin().read_to_end(&mut bytes)?;
                bytes
            }
            Some(path) => files::read_private(path)?,
            None => editor(&plaintext, secret.name)?,
        };
        if edited.as_slice() != plaintext.as_slice() {
            let encrypted = envelope::encrypt(&edited, &metadata.recipients)?;
            self.record(secret, &encrypted, &metadata.recipients)?;
        }
        Ok(())
    }

    pub fn export_derived(
        &self,
        inventory: &Inventory,
        secret: SecretPath<'_>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let generator = inventory
            .scope_config(secret.scope)
            .and_then(|config| config.secrets.get(secret.name));
        let path = self.path(secret, "age");
        let generator = generator.with_context(|| {
            format!(
                "no such encrypted file or declared secret: {}",
                path.display()
            )
        })?;
        ensure!(
            !generator.is_prompt(),
            "{} is missing; run update to initialize it",
            path.display()
        );
        let seed = self.seed(secret.scope)?;
        Ok(derive::generate(&seed, secret.scope, secret.name, generator)?.private)
    }

    fn host_recipient(&self, host: &Host) -> Result<String> {
        let scope = host.config.id.scope();
        let name = &host.identity;
        match self.stored_metadata(SecretPath { scope, name })? {
            Some(StoredMetadata::Derived(meta)) => meta.public_key,
            _ => None,
        }
        .context("missing host public key; run update")
    }

    fn derived_metadata(
        &self,
        secret: SecretPath<'_>,
        generator: &Generator,
        payload_hash: Option<&str>,
        seed: &mut Option<Seed>,
    ) -> Result<DerivedMetadata> {
        let mut metadata = DerivedMetadata {
            payload_hash: payload_hash.unwrap_or_default().into(),
            public_key: None,
            generator: None,
        };
        if !generator.has_public_key() {
            return Ok(metadata);
        }

        let cached = match self.stored_metadata(secret)? {
            Some(StoredMetadata::Derived(cached))
                if payload_hash == Some(cached.payload_hash.as_str())
                    && cached.public_key.is_some() =>
            {
                Some(cached)
            }
            _ => None,
        };
        if let Some(cached) = cached
            && cached.generator.as_ref() == Some(generator)
        {
            return Ok(cached);
        }

        if seed.is_none() {
            *seed = Some(self.seed(secret.scope)?);
        }
        metadata.public_key = derive::generate(
            seed.as_ref().context("missing seed")?,
            secret.scope,
            secret.name,
            generator,
        )?
        .public_key;
        metadata.generator = Some(generator.clone());
        Ok(metadata)
    }

    fn seed(&self, scope: Scope<'_>) -> Result<Seed> {
        let path = self.path(SecretPath::seed(scope), "age");
        let data =
            fs::read(&path).with_context(|| format!("reading seed backup {}", path.display()))?;
        envelope::decrypt_seed(&data, &self.identities)
            .with_context(|| format!("opening {}", path.display()))
    }

    fn plan_encrypted<'s>(
        &self,
        secret: SecretPath<'s>,
        recipients: &[String],
        updates: &mut Vec<Update<'s>>,
    ) -> Result<Option<Metadata>> {
        let path = self.path(secret, "age");
        let previous = self.metadata(secret)?;
        let Some(data) = files::optional(&path)? else {
            ensure!(
                previous.is_none(),
                "{} is missing but its metadata exists",
                path.display()
            );
            return Ok(None);
        };
        let metadata = encrypted_metadata(&data, recipients)?;
        if previous.as_ref() != Some(&metadata) {
            updates.push(Update::Rewrap(secret, metadata.clone(), previous));
        }
        Ok(Some(metadata))
    }

    fn plan_removals(&self, inventory: &Inventory, updates: &mut Vec<Update<'_>>) -> Result<()> {
        let mut files = Vec::new();
        let mut directories = Vec::new();
        for entry in fs::read_dir(self.dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let directory = entry.path();
            let seed = directory.join("seed.age");
            let Ok(secret) = SecretPath::from_file(&seed) else {
                continue;
            };
            let config = inventory.scope_config(secret.scope);
            let mut empty_after_removal = true;
            for entry in fs::read_dir(&directory)? {
                let entry = entry?;
                let path = entry.path();
                if let Ok(secret) = SecretPath::from_record(&path)
                    && path
                        .extension()
                        .is_some_and(|ext| ext == "age" || ext == "json")
                    && !entry.file_type()?.is_dir()
                    && config.is_none_or(|config| {
                        secret.name != inventory::SEED_NAME
                            && !config.secrets.contains_key(secret.name)
                    })
                {
                    files.push(path);
                } else {
                    empty_after_removal = false;
                }
            }
            if config.is_none() && empty_after_removal {
                directories.push(directory);
            }
        }
        files.sort();
        directories.sort();
        updates.extend(files.into_iter().map(Update::RemoveFile));
        updates.extend(directories.into_iter().map(Update::RemoveDirectory));
        Ok(())
    }

    fn path(&self, secret: SecretPath<'_>, extension: &str) -> PathBuf {
        self.dir.join(secret.relative(extension))
    }

    fn metadata(&self, secret: SecretPath<'_>) -> Result<Option<Metadata>> {
        Ok(match self.stored_metadata(secret)? {
            Some(StoredMetadata::Encrypted(meta)) => Some(meta),
            _ => None,
        })
    }

    fn stored_metadata(&self, secret: SecretPath<'_>) -> Result<Option<StoredMetadata>> {
        files::optional(&self.path(secret, "json"))?
            .map(|data| serde_json::from_slice(&data).map_err(Into::into))
            .transpose()
    }

    fn record(
        &self,
        secret: SecretPath<'_>,
        data: &[u8],
        recipients: &[String],
    ) -> Result<Metadata> {
        let metadata = encrypted_metadata(data, recipients)?;
        let path = self.path(secret, "age");
        let parent = files::parent_dir(&path);
        fs::create_dir_all(parent)?;
        let ciphertext = files::stage(parent, data, 0o644)?;
        let dir = File::open(parent)?;
        let metadata_path = self.path(secret, "json");
        match fs::remove_file(&metadata_path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("removing {}", metadata_path.display()));
            }
        }
        // Make the metadata removal durable before publishing the replacement.
        dir.sync_all()?;
        ciphertext
            .persist(&path)
            .with_context(|| format!("writing {}", path.display()))?;
        dir.sync_all()?;
        self.write_metadata(secret, &metadata)?;
        Ok(metadata)
    }

    fn write_metadata(&self, secret: SecretPath<'_>, metadata: &impl Serialize) -> Result<()> {
        let path = self.path(secret, "json");
        let json = metadata_json(metadata)?;
        if files::optional(&path)?.as_deref() != Some(&json) {
            files::write(&path, &json, 0o644)?;
        }
        Ok(())
    }
}

fn encrypted_metadata(data: &[u8], recipients: &[String]) -> Result<Metadata> {
    let payload = envelope::payload(data)?;
    Ok(Metadata {
        recipients: recipients.to_vec(),
        header_hash: hex::encode(Sha256::digest(&data[..data.len() - payload.len()])),
        payload_hash: hex::encode(Sha256::digest(payload)),
    })
}

fn metadata_json(metadata: &impl Serialize) -> Result<Vec<u8>> {
    let mut json = serde_json::to_vec_pretty(metadata)?;
    json.push(b'\n');
    Ok(json)
}

impl Update<'_> {
    fn show(&self) {
        match self {
            Self::Seed(secret, _, recipients) | Self::Prompt(secret, recipients) => {
                eprintln!("Create {}", secret.relative("age").display());
                show_recipients(&[], recipients);
            }
            Self::Rewrap(secret, metadata, previous) => {
                let path = secret.relative("age");
                let previous = previous
                    .as_ref()
                    .map(|value| value.recipients.as_slice())
                    .unwrap_or_default();
                if previous == metadata.recipients {
                    eprintln!("Repair {}", path.display());
                } else {
                    eprintln!("Recipient changes for {}:", path.display());
                    show_recipients(previous, &metadata.recipients);
                }
            }
            Self::Metadata(path, _) => eprintln!("Update {}", path.display()),
            Self::RemoveFile(path) | Self::RemoveDirectory(path) => {
                eprintln!("Remove {}", path.display())
            }
        }
    }
}

fn show_recipients(previous: &[String], recipients: &[String]) {
    for recipient in recipients
        .iter()
        .filter(|recipient| !previous.contains(recipient))
    {
        eprintln!("  + {}", abbreviate_recipient(recipient));
    }
    for recipient in previous
        .iter()
        .filter(|recipient| !recipients.contains(recipient))
    {
        eprintln!("  - {}", abbreviate_recipient(recipient));
    }
}

fn abbreviate_recipient(recipient: &str) -> std::borrow::Cow<'_, str> {
    const PREFIX_LEN: usize = 16;
    const SUFFIX_LEN: usize = 8;
    const ELLIPSIS: &str = "...";

    if recipient.len() > PREFIX_LEN + ELLIPSIS.len() + SUFFIX_LEN && recipient.is_ascii() {
        let prefix = &recipient[..PREFIX_LEN];
        let suffix = &recipient[recipient.len() - SUFFIX_LEN..];
        format!("{prefix}{ELLIPSIS}{suffix}").into()
    } else {
        recipient.into()
    }
}

fn editor(plaintext: &[u8], name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let editor = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| "vi".into());
    let args = shell_words::split(&editor)?;
    let (command, args) = args.split_first().context("empty editor command")?;
    let shared_memory = Path::new("/dev/shm");
    files::secure_dir(shared_memory, false, true)?;
    let dir = files::private_tempdir()
        .tempdir_in(shared_memory)
        .context("creating a private editor directory in /dev/shm")?;
    let path = dir.path().join(name);
    files::write(&path, plaintext, 0o600)?;
    let mut editor = Command::new(command);
    editor.args(args);
    if matches!(
        Path::new(command)
            .file_name()
            .and_then(|name| name.to_str()),
        Some("vi" | "vim" | "nvim")
    ) {
        editor.args([
            "-n",
            "-i",
            "NONE",
            "-c",
            "set nobackup nowritebackup noundofile",
        ]);
    }
    for variable in [
        "TMPDIR",
        "TMP",
        "TEMP",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_DATA_HOME",
    ] {
        editor.env(variable, dir.path());
    }
    ensure!(
        editor.arg(&path).status()?.success(),
        "editor failed for {name}"
    );
    files::read_private(&path)
}

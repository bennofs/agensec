use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, Write},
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

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Metadata {
    recipients: Vec<String>,
    header_hash: String,
    payload_hash: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DerivedMetadata {
    // Derived secrets share their seed backup's ciphertext payload.
    payload_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredMetadata {
    Encrypted(Metadata),
    Derived(DerivedMetadata),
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

    pub fn update(&self, inventory: &Inventory, approved: bool) -> Result<()> {
        let mut public_keys = BTreeMap::new();
        for config in inventory.scope_configs() {
            let scope = config.id.scope();
            let seed = self.load_or_generate_seed(scope)?;
            let recipients = inventory.recipients(config, |host| {
                let name = &host.config.id.owner;
                if let Some(key) = public_keys.get(name) {
                    return Ok(String::clone(key));
                }
                ensure!(
                    host.config.id == config.id,
                    "missing recipient for host {name}"
                );
                let key = self.host_recipient(host, Some(&seed))?;
                public_keys.insert(name.clone(), key.clone());
                Ok(key)
            })?;
            let backup = SecretPath::seed(scope);
            self.confirm_recipient_changes(backup, &config.secrets, &recipients, approved)?;
            let backup_meta = self.synchronize(backup, &recipients, || Ok(seed.as_ref()))?;
            self.generate(
                scope,
                &seed,
                &config.secrets,
                &recipients,
                &backup_meta.payload_hash,
            )?;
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
        let recipients = inventory.recipients(config, |host| self.host_recipient(host, None))?;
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

    fn host_recipient(&self, host: &Host, seed: Option<&Seed>) -> Result<String> {
        let scope = host.config.id.scope();
        let name = &host.identity;
        if let Some(seed) = seed {
            return Ok(
                derive::age_identity(seed, scope, name, &host.config.secrets[name])?
                    .to_public()
                    .to_string(),
            );
        }
        match self.stored_metadata(SecretPath { scope, name })? {
            Some(StoredMetadata::Derived(meta)) => meta.public_key,
            _ => None,
        }
        .context("missing host public key; run update")
    }

    fn load_or_generate_seed(&self, scope: Scope<'_>) -> Result<Seed> {
        let backup = SecretPath::seed(scope);
        if self.path(backup, "age").try_exists()? {
            self.seed(scope)
        } else {
            derive::random_seed()
        }
    }

    fn seed(&self, scope: Scope<'_>) -> Result<Seed> {
        let path = self.path(SecretPath::seed(scope), "age");
        let data =
            fs::read(&path).with_context(|| format!("reading seed backup {}", path.display()))?;
        envelope::decrypt_seed(&data, &self.identities)
            .with_context(|| format!("opening {}", path.display()))
    }

    fn confirm_recipient_changes(
        &self,
        backup: SecretPath<'_>,
        secrets: &BTreeMap<String, Generator>,
        recipients: &[String],
        approved: bool,
    ) -> Result<()> {
        let prompts = secrets
            .iter()
            .filter(|(_, generator)| generator.is_prompt())
            .map(|(name, _)| SecretPath {
                scope: backup.scope,
                name,
            });
        for secret in std::iter::once(backup).chain(prompts) {
            if self.path(secret, "age").try_exists()? {
                let metadata = self.metadata(secret)?;
                if metadata
                    .as_ref()
                    .is_none_or(|metadata| metadata.recipients != recipients)
                {
                    confirm_changes(
                        &secret.relative("age"),
                        metadata.as_ref(),
                        recipients,
                        approved,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn synchronize<B: AsRef<[u8]>>(
        &self,
        secret: SecretPath<'_>,
        recipients: &[String],
        create: impl FnOnce() -> Result<B>,
    ) -> Result<Metadata> {
        let path = self.path(secret, "age");
        let Some(data) = files::optional(&path)? else {
            ensure!(
                self.metadata(secret)?.is_none(),
                "{} is missing but its metadata exists",
                path.display()
            );
            return self.record(
                secret,
                &envelope::encrypt(create()?.as_ref(), recipients)?,
                recipients,
            );
        };
        let payload = envelope::payload(&data)?;
        let metadata = self.metadata(secret)?;
        let header_hash = hex::encode(Sha256::digest(&data[..data.len() - payload.len()]));
        if let Some(metadata) = metadata
            && metadata.recipients == recipients
            && metadata.header_hash == header_hash
            && metadata.payload_hash == hex::encode(Sha256::digest(payload))
        {
            return Ok(metadata);
        }
        let rewrapped = envelope::rewrap(&data, &self.identities, recipients)
            .with_context(|| format!("rewrapping {}", path.display()))?;
        self.record(secret, &rewrapped, recipients)
    }

    fn generate(
        &self,
        scope: Scope<'_>,
        seed: &Seed,
        secrets: &BTreeMap<String, Generator>,
        recipients: &[String],
        seed_payload_hash: &str,
    ) -> Result<()> {
        for (name, generator) in secrets {
            let secret = SecretPath { scope, name };
            if generator.is_prompt() {
                self.synchronize(secret, recipients, || editor(&[], name))?;
            } else {
                ensure!(
                    !self.path(secret, "age").try_exists()?,
                    "encrypted file exists for derived secret {}",
                    secret.relative("age").display()
                );
                let public_key = derive::generate(seed, scope, name, generator)?.public_key;
                self.write_metadata(
                    secret,
                    &DerivedMetadata {
                        payload_hash: seed_payload_hash.to_owned(),
                        public_key,
                    },
                )?;
            }
        }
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
        let payload = envelope::payload(data)?;
        let metadata = Metadata {
            recipients: recipients.to_vec(),
            header_hash: hex::encode(Sha256::digest(&data[..data.len() - payload.len()])),
            payload_hash: hex::encode(Sha256::digest(payload)),
        };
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
        let mut json = serde_json::to_vec_pretty(metadata)?;
        json.push(b'\n');
        if files::optional(&path)?.as_deref() != Some(&json) {
            files::write(&path, &json, 0o644)?;
        }
        Ok(())
    }
}

fn confirm_changes(
    path: &Path,
    previous: Option<&Metadata>,
    recipients: &[String],
    approved: bool,
) -> Result<()> {
    eprintln!("Recipient changes for {}:", path.display());
    let previous = previous
        .map(|metadata| metadata.recipients.as_slice())
        .unwrap_or_default();
    for recipient in recipients
        .iter()
        .filter(|recipient| !previous.contains(recipient))
    {
        eprintln!("  + {recipient}");
    }
    for recipient in previous
        .iter()
        .filter(|recipient| !recipients.contains(recipient))
    {
        eprintln!("  - {recipient}");
    }
    if !approved {
        let mut tty = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .context("recipient changes require confirmation")?;
        write!(tty, "Rewrap {}? [y/N] ", path.display())?;
        tty.flush()?;
        let mut answer = String::new();
        io::BufReader::new(tty).read_line(&mut answer)?;
        ensure!(
            answer.trim().eq_ignore_ascii_case("y"),
            "recipient change declined for {}",
            path.display()
        );
    }
    Ok(())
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

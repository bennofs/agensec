use std::{
    cell::RefCell,
    env,
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use age::{
    DecryptError, Identity, Recipient,
    armor::ArmoredReader,
    cli_common::{UiCallbacks, read_secret},
    secrecy::{ExposeSecret, SecretString},
};
use age_core::{
    format::{FileKey, Stanza, grease_the_joint, write::age_stanza},
    primitives::hkdf_into,
};
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"age-encryption.org/v1\n";
pub type Identities = Vec<Box<dyn Identity + Send + Sync>>;

pub fn identities(paths: &[PathBuf]) -> Result<Identities> {
    let default_paths = paths.is_empty().then(default_identity_paths).flatten();
    let mut identities = Vec::new();
    for path in paths.iter().chain(default_paths.iter().flatten()) {
        let file = match File::open(path) {
            Err(error) if paths.is_empty() && error.kind() == io::ErrorKind::NotFound => continue,
            result => result.with_context(|| format!("opening {}", path.display()))?,
        };
        identities.extend(
            read_identities(file, path)
                .with_context(|| format!("loading identity file {}", path.display()))?,
        );
        if paths.is_empty() {
            break;
        }
    }
    Ok(identities)
}

fn read_identities(file: File, path: &Path) -> Result<Identities> {
    let mut reader = BufReader::new(file);
    let prefix = reader.fill_buf()?;
    let identity_file = if prefix.starts_with(b"age-encryption.org/")
        || prefix.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    {
        let decryptor = age::Decryptor::new_buffered(ArmoredReader::new(reader))?;
        ensure!(
            decryptor.is_scrypt(),
            "expected a passphrase-encrypted age identity"
        );
        let identity = age::scrypt::Identity::new(identity_password(path)?);
        let plaintext = decryptor
            .decrypt([&identity as &dyn Identity].into_iter())
            .context("unlocking encrypted age identity")?;
        age::IdentityFile::from_buffer(BufReader::new(plaintext))?
    } else {
        age::IdentityFile::from_buffer(reader)?
    };
    Ok(identity_file
        .with_callbacks(UiCallbacks)
        .into_identities()?)
}

fn identity_password(path: &Path) -> Result<SecretString> {
    let Some(command) = env::var_os("AGENSEC_PASSWORD_CMD") else {
        return read_secret(
            &format!("Enter passphrase for {}", path.display()),
            "Passphrase",
            None,
        )
        .map_err(|error| anyhow!("reading identity passphrase: {error}"));
    };

    let output = Command::new("sh")
        .arg("-c")
        .arg(command)
        .stderr(Stdio::null())
        .output()
        .context("running AGENSEC_PASSWORD_CMD")?;
    let stdout = Zeroizing::new(output.stdout);
    ensure!(
        output.status.success(),
        "AGENSEC_PASSWORD_CMD failed ({})",
        output.status
    );
    let password =
        std::str::from_utf8(&stdout).context("AGENSEC_PASSWORD_CMD returned invalid UTF-8")?;
    let password = password
        .strip_suffix("\r\n")
        .or_else(|| password.strip_suffix('\n'))
        .unwrap_or(password);
    ensure!(
        !password.is_empty(),
        "AGENSEC_PASSWORD_CMD returned an empty passphrase"
    );
    Ok(SecretString::from(password))
}

fn default_identity_paths() -> Option<[PathBuf; 2]> {
    env::var_os("XDG_CONFIG_HOME")
        .filter(|dir| Path::new(dir).is_absolute())
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME")
                .filter(|dir| Path::new(dir).is_absolute())
                .map(|dir| PathBuf::from(dir).join(".config"))
        })
        .map(|dir| {
            [
                dir.join("agensec/identity.age"),
                dir.join("agensec/identity.txt"),
            ]
        })
}

pub fn recipient(value: &str) -> Result<Box<dyn Recipient>> {
    if value.starts_with("age1pq1") {
        return Ok(Box::new(
            value
                .parse::<age::pq::Recipient>()
                .map_err(|error| anyhow!(error))?,
        ));
    }
    if value.starts_with("age1tagpq1") {
        return Ok(Box::new(
            value
                .parse::<age::tagpq::Recipient>()
                .map_err(|error| anyhow!(error))?,
        ));
    }
    anyhow::bail!("expected a native post-quantum age recipient (age1pq1 or age1tagpq1)")
}

pub fn encrypt(data: &[u8], recipients: &[String]) -> Result<Vec<u8>> {
    let recipients = recipients
        .iter()
        .map(|value| recipient(value))
        .collect::<Result<Vec<_>>>()?;
    let mut encrypted = Vec::new();
    let mut writer = age::Encryptor::with_recipients(recipients.iter().map(Box::as_ref))?
        .wrap_output(&mut encrypted)?;
    writer.write_all(data)?;
    writer.finish()?;
    Ok(encrypted)
}

fn decrypt_reader<'a>(
    data: &'a [u8],
    identities: &Identities,
) -> Result<age::stream::StreamReader<&'a [u8]>> {
    Ok(age::Decryptor::new_buffered(data)?.decrypt(
        identities
            .iter()
            .map(|identity| identity.as_ref() as &dyn Identity),
    )?)
}

pub fn decrypt(data: &[u8], identities: &Identities) -> Result<Zeroizing<Vec<u8>>> {
    let mut plaintext = Zeroizing::new(Vec::new());
    decrypt_reader(data, identities)?.read_to_end(&mut plaintext)?;
    Ok(plaintext)
}

pub fn decrypt_seed(data: &[u8], identities: &Identities) -> Result<crate::derive::Seed> {
    crate::derive::Seed::read(decrypt_reader(data, identities)?)
}

pub fn payload(data: &[u8]) -> Result<&[u8]> {
    let mut offset = MAGIC.len();
    let header = data
        .strip_prefix(MAGIC)
        .context("expected a binary age v1 file")?;
    for line in header.split_inclusive(|byte| *byte == b'\n') {
        offset += line.len();
        if line.starts_with(b"--- ") {
            ensure!(
                line.len() == 48 && line.ends_with(b"\n") && data.len() - offset >= 32,
                "invalid age header footer"
            );
            return Ok(&data[offset..]);
        }
    }
    anyhow::bail!("missing age header footer")
}

struct Capture<'a> {
    identity: &'a dyn Identity,
    key: &'a RefCell<Option<FileKey>>,
}

impl Identity for Capture<'_> {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        self.unwrap_stanzas(std::slice::from_ref(stanza))
    }

    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, DecryptError>> {
        self.identity.unwrap_stanzas(stanzas).map(|result| {
            result.inspect(|key| {
                self.key.replace(Some(FileKey::init_with_mut(|saved| {
                    saved.copy_from_slice(key.expose_secret())
                })));
            })
        })
    }
}

pub fn rewrap(data: &[u8], identities: &Identities, recipients: &[String]) -> Result<Vec<u8>> {
    let key = RefCell::new(None);
    let capture = identities
        .iter()
        .map(|identity| Capture {
            identity: identity.as_ref(),
            key: &key,
        })
        .collect::<Vec<_>>();
    let mut reader = age::Decryptor::new_buffered(data)?
        .decrypt(capture.iter().map(|identity| identity as &dyn Identity))?;
    io::copy(&mut reader, &mut io::sink())?;
    let key = key.into_inner().context("missing age file key")?;
    ensure!(!recipients.is_empty(), "empty recipient list");
    let mut output = MAGIC.to_vec();
    for value in recipients {
        let (stanzas, labels) = recipient(value)?.wrap_file_key(&key)?;
        ensure!(
            labels.contains("postquantum") && labels.len() == 1,
            "incompatible age recipient labels"
        );
        for stanza in stanzas {
            write_stanza(&mut output, &stanza)?;
        }
    }
    write_stanza(&mut output, &grease_the_joint())?;
    // The age v1 header MAC covers the footer marker, excluding its space and MAC.
    output.extend_from_slice(b"---");
    let mut mac_key = Zeroizing::new([0; 32]);
    hkdf_into(&[], b"header", key.expose_secret(), &mut mac_key);
    let mut mac = Hmac::<Sha256>::new_from_slice(mac_key.as_ref())?;
    mac.update(&output);
    writeln!(
        output,
        " {}",
        STANDARD_NO_PAD.encode(mac.finalize().into_bytes())
    )?;
    output.extend_from_slice(payload(data)?);
    Ok(output)
}

fn write_stanza(output: &mut Vec<u8>, stanza: &Stanza) -> Result<()> {
    cookie_factory::r#gen(age_stanza(&stanza.tag, &stanza.args, &stanza.body), output)
        .map_err(|error| anyhow!("writing age stanza: {error}"))?;
    Ok(())
}

use std::{io::Read, num::NonZeroU64};

use age::secrecy::ExposeSecret;
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::{Deserialize, Deserializer, Serialize, de::Error};
use ssh_key::{Algorithm, EcdsaCurve, LineEnding, PrivateKey};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

// Give each buffer its own page, including on Linux systems with 64 KiB pages.
#[repr(align(65536))]
struct SeedPage([u8; 32]);

pub struct Seed {
    // Fields drop in declaration order. Release the lock before freeing the allocation.
    _lock: region::LockGuard,
    bytes: Box<SeedPage>,
}

impl Seed {
    fn empty() -> Result<Self> {
        let bytes = Box::new(SeedPage([0; 32]));
        let lock = region::lock(bytes.0.as_ptr(), bytes.0.len()).context("locking seed memory")?;
        Ok(Self { _lock: lock, bytes })
    }

    pub fn as_ref(&self) -> &[u8; 32] {
        &self.bytes.0
    }

    fn as_mut(&mut self) -> &mut [u8; 32] {
        &mut self.bytes.0
    }

    pub fn read(mut reader: impl Read) -> Result<Self> {
        let mut seed = Self::empty()?;
        reader
            .read_exact(seed.as_mut())
            .context("expected a raw 32-byte seed")?;
        let mut extra = Zeroizing::new([0]);
        ensure!(
            reader.read(extra.as_mut())? == 0,
            "expected a raw 32-byte seed"
        );
        Ok(seed)
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        self.bytes.0.zeroize();
    }
}

// The single tag and its options match the Nix generator declaration.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum Generator {
    Prompt {},
    Bytes(ByteOptions),
    Hex(ByteOptions),
    Base64(ByteOptions),
    Password(PasswordOptions),
    #[serde(rename = "ed25519-ssh")]
    Ed25519(KeyOptions),
    #[serde(rename = "ecdsa-ssh")]
    Ecdsa(KeyOptions),
    #[serde(rename = "rsa-ssh")]
    Rsa(KeyOptions),
    #[serde(rename = "x25519-wg")]
    WireGuard(KeyOptions),
    Age(KeyOptions),
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyOptions {
    #[serde(default = "first_generation")]
    generation: NonZeroU64,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ByteOptions {
    #[serde(default = "first_generation")]
    generation: NonZeroU64,
    #[serde(default = "default_size", deserialize_with = "read_size")]
    entropy_bytes: usize,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordOptions {
    #[serde(default = "first_generation")]
    generation: NonZeroU64,
    #[serde(default = "default_size", deserialize_with = "read_size")]
    length: usize,
}

fn first_generation() -> NonZeroU64 {
    NonZeroU64::MIN
}

fn default_size() -> usize {
    32
}

fn read_size<'de, D: Deserializer<'de>>(deserializer: D) -> Result<usize, D::Error> {
    let size = usize::deserialize(deserializer)?;
    if (1..=1_048_576).contains(&size) {
        Ok(size)
    } else {
        Err(D::Error::custom("size must be between 1 and 1048576"))
    }
}

impl Generator {
    pub fn is_prompt(&self) -> bool {
        matches!(self, Self::Prompt {})
    }
}

pub fn random_seed() -> Result<Seed> {
    let mut seed = Seed::empty()?;
    getrandom::fill(seed.as_mut()).map_err(|error| anyhow!(error))?;
    Ok(seed)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ScopeKind {
    Host,
    Collection,
}

impl std::fmt::Display for ScopeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Host => "host",
            Self::Collection => "collection",
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope<'a> {
    pub kind: ScopeKind,
    pub owner: &'a str,
}

pub fn host_scope(owner: &str) -> Scope<'_> {
    Scope {
        kind: ScopeKind::Host,
        owner,
    }
}

fn validate_segment(segment: &str) -> Result<()> {
    ensure!(
        !segment.is_empty() && !segment.contains('/'),
        "invalid derivation path component {segment:?}"
    );
    Ok(())
}

fn context(scope: Scope<'_>, name: &str) -> Result<String> {
    for component in [scope.owner, name] {
        validate_segment(component)?;
    }
    Ok(format!("agensec/v1/{}/{}/{name}", scope.kind, scope.owner))
}

fn stream(
    seed: &Seed,
    scope: Scope<'_>,
    name: &str,
    label: &str,
    generation: NonZeroU64,
) -> Result<blake3::OutputReader> {
    let mut hasher = blake3::Hasher::new_derive_key(&context(scope, name)?);
    // The seed and generation have fixed widths. The generator tag occupies the remainder.
    hasher
        .update(seed.as_ref())
        .update(&generation.get().to_be_bytes())
        .update(label.as_bytes());
    Ok(hasher.finalize_xof())
}

fn pq_identity(mut stream: blake3::OutputReader) -> Result<age::pq::Identity> {
    let mut seed = Seed::empty()?;
    stream.fill(seed.as_mut());
    let encoded = Zeroizing::new(bech32::encode_upper::<bech32::Bech32>(
        bech32::Hrp::parse_unchecked("AGE-SECRET-KEY-PQ-"),
        seed.as_ref(),
    )?);
    encoded
        .parse::<age::pq::Identity>()
        .map_err(|error| anyhow!(error))
}

pub fn age_identity(
    seed: &Seed,
    scope: Scope<'_>,
    name: &str,
    generator: &Generator,
) -> Result<age::pq::Identity> {
    let Generator::Age(options) = generator else {
        anyhow::bail!("the identity must use the age generator");
    };
    pq_identity(stream(seed, scope, name, "age", options.generation)?)
}

impl Generator {
    pub fn has_public_key(&self) -> bool {
        matches!(
            self,
            Self::Age(_) | Self::Ed25519(_) | Self::Ecdsa(_) | Self::Rsa(_) | Self::WireGuard(_)
        )
    }
}

pub struct Material {
    pub private: Zeroizing<Vec<u8>>,
    pub public_key: Option<String>,
}

fn ssh(mut stream: blake3::OutputReader, algorithm: Algorithm) -> Result<Material> {
    let mut seed = Seed::empty()?;
    stream.fill(seed.as_mut());
    let key = PrivateKey::random(&mut ChaCha20Rng::from_seed(*seed.as_ref()), algorithm)?;
    Ok(Material {
        private: Zeroizing::new(key.to_openssh(LineEnding::LF)?.as_bytes().to_vec()),
        public_key: Some(key.public_key().to_openssh()?),
    })
}

pub fn generate(
    seed: &Seed,
    scope: Scope<'_>,
    name: &str,
    generator: &Generator,
) -> Result<Material> {
    let stream = |label, generation| stream(seed, scope, name, label, generation);
    let bytes = |label, options: &ByteOptions| -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(vec![0; options.entropy_bytes]);
        stream(label, options.generation)?.fill(&mut bytes);
        Ok(bytes)
    };
    let mut public_key = None;
    let bytes = match generator {
        Generator::Prompt {} => anyhow::bail!("prompt secrets cannot be derived"),
        Generator::Ed25519(options) => {
            return ssh(
                stream("ed25519-ssh", options.generation)?,
                Algorithm::Ed25519,
            );
        }
        Generator::Ecdsa(options) => {
            return ssh(
                stream("ecdsa-ssh", options.generation)?,
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP256,
                },
            );
        }
        Generator::Rsa(options) => {
            return ssh(
                stream("rsa-ssh", options.generation)?,
                Algorithm::Rsa { hash: None },
            );
        }
        Generator::Age(_) => {
            let identity = age_identity(seed, scope, name, generator)?;
            public_key = Some(identity.to_public().to_string());
            Zeroizing::new(identity.to_string().expose_secret().as_bytes().to_vec())
        }
        Generator::WireGuard(options) => {
            let mut scalar = Seed::empty()?;
            stream("x25519-wg", options.generation)?.fill(scalar.as_mut());
            scalar.as_mut()[0] &= 248;
            scalar.as_mut()[31] &= 127;
            scalar.as_mut()[31] |= 64;
            let private = StaticSecret::from(*scalar.as_ref());
            public_key = Some(STANDARD.encode(PublicKey::from(&private).as_bytes()));
            Zeroizing::new(STANDARD.encode(scalar.as_ref()).into_bytes())
        }
        Generator::Bytes(options) => bytes("bytes", options)?,
        Generator::Hex(options) => {
            Zeroizing::new(hex::encode(&*bytes("hex", options)?).into_bytes())
        }
        Generator::Base64(options) => {
            Zeroizing::new(STANDARD.encode(&*bytes("base64", options)?).into_bytes())
        }
        Generator::Password(options) => {
            let mut stream = stream("password", options.generation)?;
            let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
            let mut bytes = Zeroizing::new(Vec::with_capacity(options.length));
            while bytes.len() < options.length {
                let mut sample = [0];
                stream.fill(&mut sample);
                if sample[0] < 248 {
                    bytes.push(alphabet[usize::from(sample[0]) % alphabet.len()]);
                }
            }
            bytes
        }
    };
    Ok(Material {
        private: bytes,
        public_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collection(owner: &str) -> Scope<'_> {
        Scope {
            kind: ScopeKind::Collection,
            owner,
        }
    }

    #[test]
    fn context_has_one_name_per_component() -> Result<()> {
        assert_eq!(
            context(host_scope("alpha.example"), "api-token")?,
            "agensec/v1/host/alpha.example/api-token"
        );
        assert_eq!(
            context(collection("alpha.example"), "api-token")?,
            "agensec/v1/collection/alpha.example/api-token"
        );
        for (scope, name) in [
            (host_scope("alpha/extra"), "token"),
            (collection("alpha/extra"), "token"),
            (host_scope("alpha"), "extra/token"),
            (host_scope(""), "token"),
        ] {
            assert!(context(scope, name).is_err());
        }
        Ok(())
    }

    #[test]
    fn kind_and_generation_separate_streams_at_the_same_path() -> Result<()> {
        let seed = Seed::read([7; 32].as_slice())?;
        let derive = |declaration| -> Result<_> {
            let generator = serde_json::from_str(declaration)?;
            Ok(generate(&seed, host_scope("alpha"), "token", &generator)?.private)
        };
        let initial = derive(r#"{"hex":{}}"#)?;
        let rotated = derive(r#"{"hex":{"generation":2}}"#)?;
        assert_ne!(initial, rotated);
        let raw = derive(r#"{"bytes":{}}"#)?;
        assert_ne!(hex::decode(&*initial)?, *raw);
        Ok(())
    }

    #[test]
    fn generated_text_preserves_legacy_values_without_the_added_newline() -> Result<()> {
        let seed = Seed::read([0; 32].as_slice())?;
        // Values recorded before removing the appended LF, with that LF omitted.
        for (kind, expected) in [
            (
                "hex",
                "c3baa9bc4ee3b4b9afa8e78a3e378730496e8dda60744d86d34f6e7446c6b179",
            ),
            ("base64", "hIRuli9+4I5YjGGgb7X1TfIpnTc2RCb5QBCpCufNDrU="),
            ("password", "xh6rv7MYdtOZQM7psqLaoW6yXHNbiidn"),
            ("x25519-wg", "UOwanPQxGnVskJo92oazM0/YXuXCOMVQsdlfzAapVHg="),
            (
                "age",
                "AGE-SECRET-KEY-PQ-10CKR0MGLM3LZVNEKA2KRU6JQTY78204Q0YJHZY8QJ8ZDJULCA8VS9NY8N3",
            ),
        ] {
            let generator = serde_json::from_value(serde_json::json!({(kind): {}}))?;
            let material = generate(&seed, host_scope("fixture"), kind, &generator)?;
            assert_eq!(material.private.as_slice(), expected.as_bytes(), "{kind}");
        }
        Ok(())
    }
}

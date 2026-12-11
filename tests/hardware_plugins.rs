use std::{
    cell::RefCell, collections::HashSet, fs, io::Write, os::unix::fs::PermissionsExt,
    process::Command,
};

use age::Recipient;
use age_core::{
    format::{FileKey, Stanza},
    secrecy::ExposeSecret,
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use hpke::{Kem, Serializable};

struct RecordFileKey<'a> {
    recipient: &'a dyn Recipient,
    file_key: &'a RefCell<String>,
}

impl Recipient for RecordFileKey<'_> {
    fn wrap_file_key(
        &self,
        key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        self.file_key
            .replace(STANDARD_NO_PAD.encode(key.expose_secret()));
        self.recipient.wrap_file_key(key)
    }
}

#[test]
fn pq_file_keys_can_be_recovered_over_the_age_identity_plugin_protocol() {
    let xwing = age::pq::Identity::generate().to_public();
    let (_, tagged_key) = hpke::kem::MlKem768P256::derive_keypair(&[7; 32]);
    let tagged: age::tagpq::Recipient = age_core::primitives::bech32_encode(
        bech32::Hrp::parse_unchecked("age1tagpq"),
        tagged_key.to_bytes().as_slice(),
    )
    .parse()
    .unwrap();
    for (name, recipient, stanza) in [
        ("fido2-hmac", &xwing as &dyn Recipient, "mlkem768x25519"),
        ("yubikey", &tagged as &dyn Recipient, "mlkem768p256tagv2"),
    ] {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let secrets = dir.path().join("secrets/host-test");
        fs::create_dir_all(&secrets).unwrap();
        let plugin = dir.path().join(format!("age-plugin-{name}"));
        // Stand in for a connected hardware token after the plugin receives its PQ stanza.
        fs::write(
            &plugin,
            r#"#!/bin/sh
matched=no
while IFS= read -r line; do
  case "$line" in
    "-> recipient-stanza 0 $TEST_STANZA "*) matched=yes ;;
    '-> done') IFS= read -r blank; break ;;
  esac
done
if [ "$matched" = yes ]; then
  printf '%s\n%s\n' '-> file-key 0' "$TEST_FILE_KEY"
  while IFS= read -r line; do
    if [ "$line" = '-> ok' ]; then
      IFS= read -r blank
      break
    fi
  done
fi
printf '%s\n\n' '-> done'
"#,
        )
        .unwrap();
        fs::set_permissions(&plugin, fs::Permissions::from_mode(0o700)).unwrap();
        let identity = bech32::encode_upper::<bech32::Bech32>(
            bech32::Hrp::parse(&format!("AGE-PLUGIN-{}-", name.to_uppercase())).unwrap(),
            &[1, 2, 3],
        )
        .unwrap();
        let identity_path = dir.path().join("identity");
        fs::write(&identity_path, format!("{identity}\n")).unwrap();
        let key = RefCell::new(String::new());
        let record = RecordFileKey {
            recipient,
            file_key: &key,
        };
        let mut ciphertext = Vec::new();
        let mut writer = age::Encryptor::with_recipients([&record as &dyn Recipient].into_iter())
            .unwrap()
            .wrap_output(&mut ciphertext)
            .unwrap();
        let seed = [17; 32];
        writer.write_all(&seed).unwrap();
        writer.finish().unwrap();
        fs::write(secrets.join("seed.age"), ciphertext).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_agensec"))
            .current_dir(dir.path())
            .env("PATH", dir.path())
            .env("TEST_STANZA", stanza)
            .env("TEST_FILE_KEY", key.into_inner())
            .args([
                "-i",
                "identity",
                "export",
                "secrets/host-test/seed.age",
                "--output",
                "seed",
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(fs::read(dir.path().join("seed")).unwrap(), seed);
    }
}

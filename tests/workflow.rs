use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use age::secrecy::ExposeSecret;
use serde_json::{Value, json};

struct Workspace {
    root: tempfile::TempDir,
    editor: PathBuf,
}

impl Workspace {
    fn new() -> Self {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let editor = root.path().join("editor");
        fs::write(
            &editor,
            r#"#!/bin/sh
case "$1" in /dev/shm/*) ;; *) exit 1 ;; esac
[ "${1%/*}" = "$TMPDIR" ] || exit 1
[ "$TMPDIR" = "$XDG_STATE_HOME" ] || exit 1
[ "$(stat -c %a "$TMPDIR")" = 700 ] || exit 1
printf 'initial external secret' > "$1"
"#,
        )
        .unwrap();
        fs::set_permissions(&editor, fs::Permissions::from_mode(0o700)).unwrap();
        Self { root, editor }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_agensec"));
        command
            .current_dir(self.root.path())
            .env_remove("VISUAL")
            .env("EDITOR", &self.editor)
            .args(args);
        command
    }

    fn run(&self, args: &[&str]) -> Vec<u8> {
        success(self.command(args).output().unwrap())
    }

    fn admin(&self, args: &[&str]) -> Vec<u8> {
        success(
            self.command(&[
                "--inventory",
                "inventory.json",
                "-i",
                "master-a",
                "-i",
                "master-b",
            ])
            .args(args)
            .output()
            .unwrap(),
        )
    }

    fn plaintext(
        &self,
        file: &str,
        identity: &age::pq::Identity,
    ) -> Result<Vec<u8>, age::DecryptError> {
        let data = fs::read(self.path(file)).unwrap();
        let mut bytes = vec![];
        age::Decryptor::new_buffered(data.as_slice())?
            .decrypt([identity as &dyn age::Identity].into_iter())?
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    fn seed(&self, directory: &str) -> PathBuf {
        let output = self.path(&format!("extra-files/{directory}/var/lib/agensec/seed"));
        self.run(&[
            "-i",
            "master-a",
            "-i",
            "master-b",
            "export",
            &format!("secrets/{directory}/seed.age"),
            "--output",
            output.to_str().unwrap(),
        ]);
        output
    }

    fn payload(&self, stem: &str) -> Vec<u8> {
        self.run(&["payload", &format!("secrets/{stem}.age")])
    }

    fn meta(&self, stem: &str) -> Value {
        serde_json::from_slice(&fs::read(self.path(&format!("secrets/{stem}.json"))).unwrap())
            .unwrap()
    }

    fn public(&self, stem: &str) -> String {
        self.meta(stem)["publicKey"].as_str().unwrap().to_owned()
    }

    fn inventory(&self, value: &Value) {
        let mut inventory = value.clone();
        for host in inventory.as_object_mut().unwrap().values_mut() {
            host["identityName"] = json!("age");
            let secrets = host["secrets"].as_object_mut().unwrap();
            for (name, kind) in [
                ("age", "age"),
                ("ssh_host_ed25519_key", "ed25519-ssh"),
                ("ssh_host_ecdsa_key", "ecdsa-ssh"),
                ("ssh_host_rsa_key", "rsa-ssh"),
                ("initrd-ssh_host_ed25519_key", "ed25519-ssh"),
            ] {
                secrets.insert(name.into(), json!({(kind): {}}));
            }
        }
        fs::write(
            self.path("inventory.json"),
            serde_json::to_vec(&json!({"version": 1, "hosts": inventory, "collections": {}}))
                .unwrap(),
        )
        .unwrap();
    }
}

fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn public_ssh(private: &Path) -> Vec<u8> {
    success(
        Command::new("ssh-keygen")
            .arg("-y")
            .arg("-f")
            .arg(private)
            .output()
            .unwrap(),
    )
}

#[test]
fn host_and_collection_lifecycle() {
    let ws = Workspace::new();
    let master_a = age::pq::Identity::generate();
    let master_b = age::pq::Identity::generate();
    for (name, identity) in [("master-a", &master_a), ("master-b", &master_b)] {
        fs::write(
            ws.path(name),
            format!("{}\n", identity.to_string().expose_secret()),
        )
        .unwrap();
    }
    let collection = json!({"shared": {"secrets": {
        "api-key": {"prompt": {}},
        "vpn": {"x25519-wg": {}},
        "password": {"password": {}}
    }}});
    let mut inventory = json!({"alpha": {
        "hostname": "alpha", "masterRecipients": [master_a.to_public().to_string()],
        "secrets": {"luks": {"password": {"length": 48}}, "external": {"prompt": {}}, "signing": {"ed25519-ssh": {}}},
        "collections": collection
    }});
    ws.inventory(&inventory);
    inventory["alpha"]["secrets"]["seed"] = json!({"hex": {}});
    ws.inventory(&inventory);
    let rejected = ws
        .command(&["--inventory", "inventory.json", "update"])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("reserved secret name seed"));
    inventory["alpha"]["secrets"]
        .as_object_mut()
        .unwrap()
        .remove("seed");
    ws.inventory(&inventory);
    inventory["alpha"]["scope"] = json!("custom");
    ws.inventory(&inventory);
    let invalid_scope = ws
        .command(&["--inventory", "inventory.json", "update"])
        .output()
        .unwrap();
    assert!(!invalid_scope.status.success());
    assert!(String::from_utf8_lossy(&invalid_scope.stderr).contains("unknown field `scope`"));
    inventory["alpha"].as_object_mut().unwrap().remove("scope");
    inventory["alpha"]["collections"]["shared"]["scope"] = json!("custom");
    ws.inventory(&inventory);
    let invalid_collection = ws
        .command(&["--inventory", "inventory.json", "update"])
        .output()
        .unwrap();
    assert!(!invalid_collection.status.success());
    assert!(String::from_utf8_lossy(&invalid_collection.stderr).contains("unknown field `scope`"));
    inventory["alpha"]["collections"]["shared"]
        .as_object_mut()
        .unwrap()
        .remove("scope");

    ws.inventory(&inventory);
    ws.admin(&["update", "--yes"]);

    let host_seed = ws.seed("host-alpha");
    assert_eq!(
        fs::metadata(&host_seed).unwrap().permissions().mode() & 0o777,
        0o400
    );
    assert_eq!(
        ws.plaintext("secrets/host-alpha/seed.age", &master_a)
            .unwrap(),
        fs::read(&host_seed).unwrap()
    );
    assert_eq!(fs::metadata(&host_seed).unwrap().len(), 32);
    fs::create_dir_all(ws.path(".config/agensec")).unwrap();
    fs::copy(ws.path("master-a"), ws.path(".config/agensec/identity.txt")).unwrap();
    let export = ["export", "secrets/host-alpha/seed.age"];
    let default_seed = success(
        ws.command(&export)
            .env("XDG_CONFIG_HOME", ws.path(".config"))
            .env("HOME", ws.path("unused-home"))
            .output()
            .unwrap(),
    );
    assert_eq!(default_seed, fs::read(&host_seed).unwrap());
    let fallback_seed = success(
        ws.command(&export)
            .env_remove("XDG_CONFIG_HOME")
            .env("HOME", ws.root.path())
            .output()
            .unwrap(),
    );
    assert_eq!(fallback_seed, default_seed);
    let encrypted_path = ws.path(".config/agensec/identity.age");
    let password = " test passphrase ";
    let mut recipient = age::scrypt::Recipient::new(password.into());
    recipient.set_work_factor(2);
    let identity = master_a.to_string();
    for format in [age::armor::Format::Binary, age::armor::Format::AsciiArmor] {
        let output = age::armor::ArmoredWriter::wrap_output(
            fs::File::create(&encrypted_path).unwrap(),
            format,
        )
        .unwrap();
        let mut writer =
            age::Encryptor::with_recipients([&recipient as &dyn age::Recipient].into_iter())
                .unwrap()
                .wrap_output(output)
                .unwrap();
        writer
            .write_all(identity.expose_secret().as_bytes())
            .unwrap();
        writer.finish().unwrap().finish().unwrap();

        let unlocked_seed = success(
            ws.command(&export)
                .env_remove("XDG_CONFIG_HOME")
                .env("HOME", ws.root.path())
                .env(
                    "AGENSEC_PASSWORD_CMD",
                    format!("printf '%s\\r\\n' '{password}'"),
                )
                .output()
                .unwrap(),
        );
        assert_eq!(unlocked_seed, default_seed);
    }
    let failed_unlock = ws
        .command(&export)
        .env("XDG_CONFIG_HOME", ws.path(".config"))
        .env("AGENSEC_PASSWORD_CMD", "printf sensitive; exit 42")
        .output()
        .unwrap();
    assert!(!failed_unlock.status.success());
    let error = String::from_utf8_lossy(&failed_unlock.stderr);
    assert!(error.contains("AGENSEC_PASSWORD_CMD failed"));
    assert!(!error.contains("sensitive"));
    let explicit = ws
        .command(&["-i", "master-b"])
        .args(export)
        .env("XDG_CONFIG_HOME", ws.path(".config"))
        .output()
        .unwrap();
    assert!(!explicit.status.success());
    let recovery_stage = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/dev/shm")
        .unwrap();
    let output = recovery_stage.path().join("root/var/lib/agensec/seed");
    let args = [
        "-i",
        "master-a",
        "export",
        "secrets/host-alpha/seed.age",
        "--tmpfs",
        "--output",
        output.to_str().unwrap(),
    ];
    ws.run(&args);
    ws.run(&args);
    let parent = output.parent().unwrap();
    fs::set_permissions(parent, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(!ws.command(&args).output().unwrap().status.success());
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
    let moved = parent.with_file_name("moved");
    fs::rename(parent, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, parent).unwrap();
    assert!(!ws.command(&args).output().unwrap().status.success());
    fs::remove_file(parent).unwrap();
    fs::rename(moved, parent).unwrap();
    assert_eq!(fs::read(&output).unwrap(), fs::read(&host_seed).unwrap());
    assert_eq!(
        ws.run(&[
            "-i",
            "master-a",
            "export",
            "secrets/host-alpha/seed.age",
            "--output",
            "-"
        ]),
        fs::read(&host_seed).unwrap()
    );
    fs::set_permissions(&output, fs::Permissions::from_mode(0o600)).unwrap();
    let mut different_seed = fs::read(&host_seed).unwrap();
    different_seed[0] ^= 1;
    fs::write(&output, &different_seed).unwrap();
    let refused = ws.command(&args).output().unwrap();
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("refusing to replace a different seed")
    );
    assert_eq!(fs::read(&output).unwrap(), different_seed);

    let disk_password = ws.admin(&["export", "secrets/host-alpha/seed.age", "luks"]);
    assert_eq!(disk_password.len(), 48);
    let disk_stage = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/dev/shm")
        .unwrap();
    let disk_key = disk_stage.path().join("disk.pass");
    ws.admin(&[
        "export",
        "secrets/host-alpha/seed.age",
        "luks",
        "--tmpfs",
        "--output",
        disk_key.to_str().unwrap(),
    ]);
    assert_eq!(fs::read(&disk_key).unwrap(), disk_password);
    if Command::new("cryptsetup").arg("--version").output().is_ok() {
        check_luks_password(disk_stage.path(), &disk_password);
    }
    fs::remove_file(disk_key).unwrap();
    assert!(!ws.path("secrets/host-alpha/luks.age").exists());
    assert!(!ws.path("secrets/host-alpha/signing.age").exists());
    let seed_meta = ws.meta("host-alpha/seed");
    assert!(seed_meta["headerHash"].is_string());
    assert!(seed_meta["recipients"].is_array());
    assert!(seed_meta["payloadHash"].is_string());
    assert_eq!(
        ws.meta("host-alpha/luks"),
        json!({"payloadHash": seed_meta["payloadHash"]})
    );
    assert_eq!(
        ws.meta("host-alpha/signing")["payloadHash"],
        seed_meta["payloadHash"]
    );
    assert!(!ws.path("secrets/host-alpha/signing.pub").exists());
    assert!(ws.public("host-alpha/signing").starts_with("ssh-ed25519 "));
    assert!(ws.public("host-alpha/age").starts_with("age1pq1"));
    for (algorithm, public_format) in [
        ("ed25519", "ssh-ed25519"),
        ("ecdsa", "ecdsa-sha2-nistp256"),
        ("rsa", "ssh-rsa"),
    ] {
        assert!(
            ws.public(&format!("host-alpha/ssh_host_{algorithm}_key"))
                .starts_with(public_format)
        );
    }

    let initrd_key = ws.path("initrd/ssh_host_ed25519_key");
    ws.run(&[
        "derive-file",
        "alpha",
        "--name",
        "initrd-ssh_host_ed25519_key",
        "--generator",
        r#"{"ed25519-ssh": {}}"#,
        "--seed-file",
        host_seed.to_str().unwrap(),
        "--output",
        initrd_key.to_str().unwrap(),
    ]);
    assert_eq!(
        public_ssh(&initrd_key).trim_ascii_end(),
        ws.public("host-alpha/initrd-ssh_host_ed25519_key")
            .as_bytes()
    );
    assert_ne!(
        public_ssh(&initrd_key).trim_ascii_end(),
        ws.public("host-alpha/ssh_host_ed25519_key").as_bytes()
    );
    assert_eq!(
        fs::read_dir(initrd_key.parent().unwrap()).unwrap().count(),
        1
    );

    let api_payload = ws.payload("collection-shared/api-key");
    let seed_payload = ws.payload("collection-shared/seed");
    let public = ws.public("collection-shared/vpn");
    let initial_api = fs::read(ws.path("secrets/collection-shared/api-key.age")).unwrap();
    let collection_seed = ws
        .plaintext("secrets/collection-shared/seed.age", &master_a)
        .unwrap();
    assert!(
        ws.plaintext("secrets/collection-shared/seed.age", &master_b)
            .is_err()
    );
    assert_eq!(
        ws.plaintext("secrets/collection-shared/api-key.age", &master_a)
            .unwrap(),
        b"initial external secret"
    );
    assert!(!ws.path("secrets/collection-shared/vpn.age").exists());
    assert_eq!(
        ws.run(&[
            "-i",
            "master-a",
            "export",
            "secrets/collection-shared/api-key.age",
            "--output",
            "-"
        ]),
        b"initial external secret"
    );
    let missing = ws
        .command(&[
            "-i",
            "master-a",
            "export",
            "secrets/host-alpha/luks.age",
            "--output",
            "-",
        ])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    let overwrite = ws
        .command(&[
            "-i",
            "master-a",
            "export",
            "secrets/collection-shared/api-key.age",
            "--output",
            "secrets/collection-shared/api-key.age",
        ])
        .output()
        .unwrap();
    assert!(!overwrite.status.success());
    assert_eq!(
        fs::read(ws.path("secrets/collection-shared/api-key.age")).unwrap(),
        initial_api
    );

    ws.admin(&["update"]);
    assert_eq!(
        initial_api,
        fs::read(ws.path("secrets/collection-shared/api-key.age")).unwrap()
    );

    inventory["beta"] = json!({"hostname": "beta-west", "masterRecipients": [master_b.to_public().to_string()], "secrets": {}, "collections": collection});
    ws.inventory(&inventory);
    let unapproved = ws
        .command(&[
            "--inventory",
            "inventory.json",
            "-i",
            "master-a",
            "-i",
            "master-b",
            "update",
        ])
        .output()
        .unwrap();
    assert!(!unapproved.status.success());
    assert_eq!(
        initial_api,
        fs::read(ws.path("secrets/collection-shared/api-key.age")).unwrap()
    );
    assert!(!ws.path("secrets/host-beta-west").exists());
    ws.admin(&["update", "--yes"]);
    assert_eq!(ws.payload("collection-shared/seed"), seed_payload);
    assert_eq!(ws.payload("collection-shared/api-key"), api_payload);
    assert_eq!(ws.public("collection-shared/vpn"), public);
    assert_eq!(
        ws.plaintext("secrets/collection-shared/seed.age", &master_b)
            .unwrap(),
        collection_seed
    );
    assert_ne!(
        initial_api,
        fs::read(ws.path("secrets/collection-shared/api-key.age")).unwrap()
    );
    assert_ne!(
        fs::read(ws.seed("host-beta-west")).unwrap(),
        fs::read(&host_seed).unwrap()
    );

    fs::write(&ws.editor, "#!/bin/sh\nexit 0\n").unwrap();
    ws.admin(&[
        "edit",
        ws.path("secrets/collection-shared/api-key.age")
            .to_str()
            .unwrap(),
    ]);
    assert_eq!(ws.payload("collection-shared/api-key"), api_payload);
    fs::write(&ws.editor, "#!/bin/sh\nprintf 'rotated secret' > \"$1\"\n").unwrap();
    ws.admin(&[
        "edit",
        ws.path("secrets/collection-shared/api-key.age")
            .to_str()
            .unwrap(),
    ]);
    let rotated_payload = ws.payload("collection-shared/api-key");
    assert_ne!(rotated_payload, api_payload);
    assert_eq!(
        ws.plaintext("secrets/collection-shared/api-key.age", &master_b)
            .unwrap(),
        b"rotated secret"
    );

    inventory.as_object_mut().unwrap().remove("beta");
    ws.inventory(&inventory);
    ws.admin(&["update", "--yes"]);
    assert_eq!(ws.payload("collection-shared/api-key"), rotated_payload);
    assert!(
        ws.plaintext("secrets/collection-shared/api-key.age", &master_b)
            .is_err()
    );
    assert_eq!(
        ws.admin(&[
            "export",
            "secrets/host-alpha/seed.age",
            "luks",
            "--output",
            "-"
        ]),
        disk_password
    );

    inventory["alpha"]["masterRecipients"] = json!([master_b.to_public().to_string()]);
    ws.inventory(&inventory);
    let host_files =
        ["seed", "external"].map(|name| ws.path(&format!("secrets/host-alpha/{name}.age")));
    let originals = host_files.each_ref().map(|path| fs::read(path).unwrap());
    let refused = ws
        .command(&["--inventory", "inventory.json", "-i", "master-a", "update"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let plan = String::from_utf8_lossy(&refused.stderr);
    assert!(plan.contains("Recipient changes for host-alpha/seed.age"));
    for (marker, recipient) in [('+', master_b.to_public()), ('-', master_a.to_public())] {
        let key = recipient.to_string();
        let abbreviated = format!("  {marker} {}...{}", &key[..16], &key[key.len() - 8..]);
        assert!(plan.lines().any(|line| line == abbreviated));
        assert!(!plan.contains(&key));
    }
    for (path, original) in host_files.iter().zip(originals) {
        assert_eq!(fs::read(path).unwrap(), original);
    }
    ws.admin(&["update", "--yes"]);
    for name in ["seed", "external"] {
        let path = format!("secrets/host-alpha/{name}.age");
        assert!(ws.plaintext(&path, &master_b).is_ok());
        assert!(ws.plaintext(&path, &master_a).is_err());
    }

    inventory["alpha"]["secrets"]["luks"]["password"]["generation"] = json!(2);
    ws.inventory(&inventory);
    assert_ne!(
        ws.admin(&[
            "export",
            "secrets/host-alpha/seed.age",
            "luks",
            "--output",
            "-"
        ]),
        disk_password
    );
}

fn check_luks_password(dir: &Path, password: &[u8]) {
    let image = dir.join("luks.img");
    fs::File::create(&image)
        .unwrap()
        .set_len(32 * 1024 * 1024)
        .unwrap();
    let run = |args: &[&str], input: &[u8]| {
        let mut child = Command::new("cryptsetup")
            .args(args)
            .arg(&image)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        success(child.wait_with_output().unwrap());
    };
    run(
        &[
            "luksFormat",
            "--batch-mode",
            "--disable-locks",
            "--type",
            "luks2",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--key-file",
            "-",
        ],
        password,
    );
    run(&["open", "--disable-locks", "--test-passphrase"], password);
}

#[test]
fn generated_secrets_render_inside_quoted_yaml_and_json_strings() {
    let ws = Workspace::new();
    let admin = age::pq::Identity::generate();
    fs::write(ws.path("admin"), admin.to_string().expose_secret()).unwrap();
    let generated = [
        ("base64", 44),
        ("hex", 64),
        ("password", 32),
        ("x25519-wg", 44),
    ];
    let mut generators = json!({"age": {"age": {}}, "manual": {"prompt": {}}});
    for (kind, _) in generated {
        generators[kind] = json!({(kind): {}});
    }
    let inventory = json!({"version": 1, "hosts": {"alpha": {
        "hostname": "alpha", "masterRecipients": [admin.to_public().to_string()],
        "identityName": "age", "secrets": generators, "collections": {}
    }}, "collections": {}});
    fs::write(ws.path("inventory.json"), inventory.to_string()).unwrap();
    let run = |args: &[&str]| {
        success(
            ws.command(&["--inventory", "inventory.json", "-i", "admin"])
                .args(args)
                .output()
                .unwrap(),
        )
    };
    run(&["update", "--yes"]);
    let seed_path = "secrets/host-alpha/seed.age";
    run(&["export", seed_path, "--output", "private/seed"]);

    let manual = b"  first line\r\nsecond line\t\n\n";
    let manual_file = ws.path("private/manual");
    fs::write(&manual_file, manual).unwrap();
    fs::set_permissions(manual_file, fs::Permissions::from_mode(0o600)).unwrap();
    let manual_path = "secrets/host-alpha/manual.age";
    run(&["edit", manual_path, "--from", "private/manual"]);

    let seed_backup = fs::read(ws.path(seed_path)).unwrap();
    let manual_backup = fs::read(ws.path(manual_path)).unwrap();
    let vpn_path = ws.path("secrets/host-alpha/x25519-wg.json");
    let vpn_metadata = fs::read(&vpn_path).unwrap();
    let vpn_private = run(&["export", seed_path, "x25519-wg"]);
    run(&["update"]);
    fs::remove_file(&vpn_path).unwrap();
    run(&["update", "--yes"]);
    assert_eq!(fs::read(&vpn_path).unwrap(), vpn_metadata);
    assert_eq!(fs::read(ws.path(seed_path)).unwrap(), seed_backup);
    assert_eq!(fs::read(ws.path(manual_path)).unwrap(), manual_backup);
    assert_eq!(run(&["export", seed_path, "x25519-wg"]), vpn_private);
    assert_eq!(run(&["export", manual_path]), manual);

    let owner = nix::unistd::User::from_uid(nix::unistd::geteuid())
        .unwrap()
        .unwrap()
        .name;
    let group = nix::unistd::Group::from_gid(nix::unistd::getegid())
        .unwrap()
        .unwrap()
        .name;
    let mut secrets = json!({});
    let mut placeholders = json!({});
    let mut yaml = String::new();
    let mut json_values = json!({});
    for name in generated
        .into_iter()
        .map(|(name, _)| name)
        .chain(["manual"])
    {
        secrets[name] = json!({
            "name": name, "generator": generators[name], "neededForUsers": false,
            "owner": owner, "group": group, "mode": "0400",
        });
        if name == "manual" {
            secrets[name]["source"] = json!(manual_path);
        } else {
            let placeholder = format!("<secret:{name}>");
            yaml.push_str(&format!("{name}: \"{placeholder}\"\n"));
            json_values[name] = json!(placeholder);
            placeholders[name] = json!(placeholder);
        }
    }
    let template = |content, placeholders| {
        json!({"content": content, "placeholders": placeholders,
               "owner": owner, "group": group, "mode": "0400"})
    };
    let manifest = json!({
        "hostname": "alpha", "identityName": "age", "identityGenerator": {"age": {}},
        "seedFile": "private/seed", "runtimeDir": "runtime", "secretsPath": "installed",
        "usersPath": "early", "keepGenerations": 1, "secrets": secrets,
        "templates": {
            "config.yaml": template(yaml, placeholders.clone()),
            "config.json": template(json_values.to_string(), placeholders),
            "manual": template("before<manual>after".to_owned(), json!({"manual": "<manual>"})),
        },
    });
    fs::write(ws.path("manifest.json"), manifest.to_string()).unwrap();
    ws.run(&["activate", "manifest.json"]);

    let mut expected_yaml = String::new();
    let mut expected_json = json!({});
    for (name, length) in generated {
        let value = String::from_utf8(run(&["export", seed_path, name])).unwrap();
        assert_eq!(value.len(), length, "{name}");
        assert_eq!(
            fs::read(ws.path(&format!("installed/{name}"))).unwrap(),
            value.as_bytes()
        );
        expected_yaml.push_str(&format!("{name}: \"{value}\"\n"));
        expected_json[name] = json!(value);
    }
    let rendered = |name| fs::read(ws.path(&format!("installed/rendered/{name}"))).unwrap();
    assert_eq!(rendered("config.yaml"), expected_yaml.as_bytes());
    assert_eq!(
        serde_json::from_slice::<Value>(&rendered("config.json")).unwrap(),
        expected_json
    );
    assert_eq!(fs::read(ws.path("installed/manual")).unwrap(), manual);
    assert_eq!(
        rendered("manual"),
        [b"before".as_slice(), manual, b"after"].concat()
    );
}

#[test]
fn collection_activation_uses_its_own_seed_and_the_member_host_identity() {
    let ws = Workspace::new();
    let admin = age::pq::Identity::generate();
    let inventory = json!({"version": 1, "collections": {}, "hosts": {"ops": {
        "hostname": "ops", "masterRecipients": [admin.to_public().to_string()],
        "identityName": "decrypt", "secrets": {
            "decrypt": {"age": {}}, "obsolete": {"prompt": {}}, "obsolete-derived": {"hex": {}}
        },
        "collections": {"ops": {"secrets": {
            "token": {"password": {}}, "other": {"hex": {}}
        }}}
    }}});
    fs::write(
        ws.path("inventory.json"),
        serde_json::to_vec(&inventory).unwrap(),
    )
    .unwrap();
    fs::write(ws.path("admin"), admin.to_string().expose_secret()).unwrap();
    ws.run(&[
        "--inventory",
        "inventory.json",
        "-i",
        "admin",
        "update",
        "--yes",
    ]);
    let key = ws.run(&[
        "--inventory",
        "inventory.json",
        "-i",
        "admin",
        "export",
        "secrets/host-ops/seed.age",
        "decrypt",
    ]);
    fs::write(ws.path("key"), key).unwrap();
    assert_ne!(
        ws.plaintext("secrets/host-ops/seed.age", &admin).unwrap(),
        ws.plaintext("secrets/collection-ops/seed.age", &admin)
            .unwrap()
    );
    ws.run(&[
        "-i",
        "admin",
        "export",
        "secrets/host-ops/seed.age",
        "--output",
        "private/seed",
    ]);
    let access_user = nix::unistd::User::from_uid(nix::unistd::geteuid())
        .unwrap()
        .unwrap()
        .name;
    let access_group = nix::unistd::Group::from_gid(nix::unistd::getegid())
        .unwrap()
        .unwrap()
        .name;
    let mut manifest = json!({
        "hostname": "ops", "identityName": "decrypt", "identityGenerator": {"age": {}},
        "seedFile": "private/seed", "runtimeDir": ws.path("runtime"), "secretsPath": ws.path("installed"),
        "usersPath": ws.path("early"), "keepGenerations": 2, "templates": {},
        "secrets": {"token": {"collection": "ops", "name": "token", "generator":{"password": {}},
            "encryptedSeed": "secrets/collection-ops/seed.age", "neededForUsers": false,
            "owner": access_user, "group": access_group, "mode":"0400"}}
    });
    let activate = |manifest: &Value| {
        fs::write(
            ws.path("manifest.json"),
            serde_json::to_vec(manifest).unwrap(),
        )
        .unwrap();
        ws.run(&["activate", "manifest.json"]);
        fs::read_link(ws.path("installed")).unwrap()
    };
    let cleanup = || {
        ws.run(&["cleanup", "manifest.json"]);
    };
    let first = activate(&manifest);
    let second = activate(&manifest);
    assert_ne!(first, second);
    assert!(first.join("token").is_file());
    let third = activate(&manifest);
    assert!(first.exists());
    cleanup();
    assert!(!first.exists());
    assert!(second.join("token").is_file());
    manifest["keepGenerations"] = json!(0);
    let fourth = activate(&manifest);
    cleanup();
    assert!(second.join("token").is_file());
    assert!(third.join("token").is_file());
    manifest["keepGenerations"] = json!(1);
    let current = activate(&manifest);
    cleanup();
    for old in [second, third, fourth] {
        assert!(!old.exists());
    }
    assert!(current.join("token").is_file());
    for name in ["token", "other"] {
        let value = ws.run(&[
            "--inventory",
            "inventory.json",
            "-i",
            "key",
            "export",
            "secrets/collection-ops/seed.age",
            name,
        ]);
        assert!(!value.is_empty());
        if name == "token" {
            assert_eq!(fs::read(ws.path("installed/token")).unwrap(), value);
        }
    }
    let before = fs::read(ws.path("secrets/collection-ops/seed.age")).unwrap();
    ws.run(&[
        "--inventory",
        "inventory.json",
        "-i",
        "admin",
        "-i",
        "key",
        "update",
    ]);
    assert_eq!(
        fs::read(ws.path("secrets/collection-ops/seed.age")).unwrap(),
        before
    );

    let stem = "collection-ops/seed";
    let payload = ws.payload(stem);
    let metadata = ws.meta(stem);
    fs::remove_file(ws.path("secrets/collection-ops/seed.json")).unwrap();
    ws.run(&[
        "--inventory",
        "inventory.json",
        "-i",
        "admin",
        "-i",
        "key",
        "update",
        "--yes",
    ]);
    assert_eq!(ws.payload(stem), payload);
    let repaired = ws.meta(stem);
    assert_eq!(repaired["recipients"], metadata["recipients"]);
    assert_eq!(repaired["payloadHash"], metadata["payloadHash"]);
    assert_ne!(repaired["headerHash"], metadata["headerHash"]);

    let mut inventory: Value =
        serde_json::from_slice(&fs::read(ws.path("inventory.json")).unwrap()).unwrap();
    inventory["hosts"]["ops"]["collections"]
        .as_object_mut()
        .unwrap()
        .remove("ops");
    let secrets = inventory["hosts"]["ops"]["secrets"]
        .as_object_mut()
        .unwrap();
    secrets.remove("obsolete");
    secrets.remove("obsolete-derived");
    fs::write(
        ws.path("inventory.json"),
        serde_json::to_vec(&inventory).unwrap(),
    )
    .unwrap();
    let result = ws
        .command(&["--inventory", "inventory.json", "-i", "admin", "update"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(ws.path("secrets/collection-ops/seed.age").exists());
    for name in ["obsolete.age", "obsolete.json", "obsolete-derived.json"] {
        assert!(ws.path(&format!("secrets/host-ops/{name}")).exists());
    }
    fs::write(ws.path("secrets/host-ops/README"), b"keep").unwrap();
    ws.run(&[
        "--inventory",
        "inventory.json",
        "-i",
        "admin",
        "update",
        "--yes",
    ]);
    assert!(!ws.path("secrets/collection-ops").exists());
    for name in ["obsolete.age", "obsolete.json", "obsolete-derived.json"] {
        assert!(!ws.path(&format!("secrets/host-ops/{name}")).exists());
    }
    assert!(ws.path("secrets/host-ops/README").exists());
}

#[test]
fn flake_collection_survives_without_hosts() {
    let ws = Workspace::new();
    let flake_master = age::pq::Identity::generate();
    let host_master = age::pq::Identity::generate();
    fs::write(
        ws.path("master-a"),
        flake_master.to_string().expose_secret(),
    )
    .unwrap();
    let mut inventory = json!({
        "version": 1,
        "hosts": {},
        "collections": {
            "shared": {
                "masterRecipients": [flake_master.to_public().to_string()],
                "secrets": {"token": {"prompt": {}}}
            }
        }
    });
    let update = |inventory: &Value| {
        fs::write(
            ws.path("inventory.json"),
            serde_json::to_vec(inventory).unwrap(),
        )
        .unwrap();
        ws.run(&[
            "--inventory",
            "inventory.json",
            "-i",
            "master-a",
            "update",
            "--yes",
        ]);
    };
    update(&inventory);
    let seed_hash = ws.meta("collection-shared/seed")["payloadHash"].clone();
    let token = "secrets/collection-shared/token.age";
    let original = ws.plaintext(token, &flake_master).unwrap();

    inventory["hosts"]["alpha"] = json!({
        "hostname": "alpha",
        "masterRecipients": [host_master.to_public().to_string()],
        "identityName": "age",
        "secrets": {"age": {"age": {}}},
        "collections": {"shared": {"secrets": {}}}
    });
    update(&inventory);
    assert_eq!(ws.plaintext(token, &host_master).unwrap(), original);

    inventory["hosts"] = json!({});
    update(&inventory);
    assert_eq!(ws.plaintext(token, &flake_master).unwrap(), original);
    assert!(ws.plaintext(token, &host_master).is_err());
    assert_eq!(ws.meta("collection-shared/seed")["payloadHash"], seed_hash);
}

#[test]
fn update_only_requires_identities_for_affected_files() {
    let ws = Workspace::new();
    let alpha = age::pq::Identity::generate();
    let beta = age::pq::Identity::generate();
    fs::write(ws.path("master-a"), alpha.to_string().expose_secret()).unwrap();
    let mut inventory = json!({
        "alpha": {
            "hostname": "alpha", "masterRecipients": [alpha.to_public().to_string()],
            "secrets": {}, "collections": {}
        },
        "beta": {
            "hostname": "beta", "masterRecipients": [beta.to_public().to_string()],
            "secrets": {}, "collections": {"shared": {"secrets": {}}}
        }
    });
    let update = ["--inventory", "inventory.json", "update", "--yes"];
    ws.inventory(&inventory);
    ws.run(&update);

    let beta_seed = ws.path("secrets/host-beta/seed.age");
    let backup = fs::read(&beta_seed).unwrap();
    inventory["beta"]["secrets"]["external"] = json!({"prompt": {}});
    inventory["beta"]["collections"]["shared"]["secrets"]["external"] = json!({"prompt": {}});
    ws.inventory(&inventory);
    ws.run(&update);
    ws.run(&update);
    for scope in ["host-beta", "collection-shared"] {
        assert_eq!(
            ws.plaintext(&format!("secrets/{scope}/external.age"), &beta)
                .unwrap(),
            b"initial external secret"
        );
    }

    inventory["alpha"]["secrets"]["signing"] = json!({"ed25519-ssh": {}});
    ws.inventory(&inventory);
    let with_alpha = [
        "-i",
        "master-a",
        "--inventory",
        "inventory.json",
        "update",
        "--yes",
    ];
    ws.run(&with_alpha);
    let original = ws.public("host-alpha/signing");
    inventory["alpha"]["secrets"]["signing"]["ed25519-ssh"]["generation"] = json!(2);
    ws.inventory(&inventory);
    let result = ws.command(&update).output().unwrap();
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("opening secrets/host-alpha/seed.age")
    );
    ws.run(&with_alpha);
    assert_ne!(ws.public("host-alpha/signing"), original);
    assert_eq!(fs::read(beta_seed).unwrap(), backup);
}

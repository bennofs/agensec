# Agensec

Agensec derives NixOS secrets from one 256-bit seed per host or collection. It stores encrypted seed backups, encrypted `prompt` secrets, and public keys in a configuration repository. The host keeps its raw seed in a root-only file on the installed system.

## Configure a host

Import `agensec.nixosModules.default` into your NixOS flake. Point every host at the same `secrets` directory.

```nix
{ config, ... }:
{
  networking.hostName = "alpha";
  agensec = {
    enable = true;
    secretsDir = ./secrets;
    masterRecipients = [ "age1pq1…" ];

    secrets = {
      api-token.generator.prompt = { };
      login-hash = {
        generator.prompt = { };
        neededForUsers = true;
      };
      wireguard.generator.x25519-wg = { };
    };

    collections.backups.secrets = {
      repository-password.generator.password.length = 48;
    };

    templates."service.conf".content = "token=${config.agensec.placeholder.api-token}";
  };

  systemd.services.my-service = {
    after = [ "agensec-secrets.service" ];
    restartTriggers = [ config.agensec.secrets.api-token.changeTrigger ];
  };
  systemd.services.other-service.reloadTriggers = [
    config.agensec.templates."service.conf".changeTrigger
  ];

  users.users.alice = {
    isNormalUser = true;
    hashedPasswordFile = config.agensec.secrets.login-hash.path;
  };
}
```

- `neededForUsers` uses `/run/secrets-for-users` with root-only permissions. Supply a password **hash** for `hashedPasswordFile`.
- Regular secrets and templates are published as one generation under `/run/secrets`. Set `owner`, `group`, and `mode` on each file as needed. Placeholders substitute the exact UTF-8 bytes, including any trailing newline.
- `agensec.keepGenerations` defaults to `2`, keeping the current and previous generations separately for regular and early secrets. The separate `agensec-cleanup.service` prunes old generations after regular activation. Set the value to `0` to disable pruning.
- Import the same collection declarations on each host that should install their files. All declared members receive each collection’s seed and prompt secrets. Their master recipients are the union of the member hosts’ master recipients.
- Each secret exposes its JSON metadata under `.meta`, for example `config.agensec.collections.backups.secrets.vpn.meta.publicKey`. Every published record has a `payloadHash` (hex SHA-256 of the encrypted payload). Derived secrets use their scope’s seed payload hash. Seed backups and prompt secrets also record `headerHash` and `recipients`. SSH, age, and WireGuard secrets include `publicKey`. Before the first update, `.meta` is empty. For collection template placeholders, use `config.agensec.placeholder.collection-backups-repository-password`.
- Secrets default to password generation. Other kinds are `bytes`, `hex`, `base64`, `ed25519-ssh`, `ecdsa-ssh`, `rsa-ssh`, `x25519-wg`, `age`, and `prompt`. `bytes`, `hex`, and `base64` take `entropyBytes`. Bump the selected generator’s `generation` to derive a new secret. For a registered credential such as a LUKS passphrase, update the corresponding external credential before retiring the old generation.

## Derivation paths

Host secrets use `agensec/v1/host/<hostname>/<secret>`. Collection secrets use `agensec/v1/collection/<collection>/<secret>`. A host and a collection can share a name and still have distinct seeds and derivation paths.

Hosts and collections each have their own seed backup and use the same rules for generating secrets, editing prompt secrets, and approving recipient changes. Each host also derives its age identity from its seed. A host’s recipients are its own age recipient and its configured master recipients. A collection uses the union of its member hosts’ recipients, even when it has just one member.

The CLI accepts the Nix module’s per-host inventory as JSON with `--inventory`.

- `seed` is reserved for the random 32-byte root seed in each host or collection. Agensec locks seed buffers in RAM and wipes them before unlocking. A failed lock stops the operation.
- Nix reserves `age` for the host identity. The SSH and initrd modules declare ordinary host secrets. OpenSSH reads private keys from each secret’s `.path`. When `.meta.publicKey` is available, the modules install the corresponding public key under `/etc/ssh`.
- The generator kind and generation separate streams at the same path. Length and `entropyBytes` control how much of the stream is read. A `prompt` secret uses supplied content.

## Update and edit

The repository stores each scope and owner under `secrets/<scope>-<owner>/`. Its `seed.age`, encrypted prompt secrets, and per-secret `.json` metadata sit side by side.

```sh
agensec -i /secure/master.agekey update
agensec -i /secure/master.agekey edit secrets/host-alpha/api-token.age
agensec -i /secure/master.agekey export secrets/host-alpha/seed.age --output /secure/staging/var/lib/agensec/seed
```

- `export FILE.age` decrypts an existing file without evaluating Nix. To export a named secret from a scope, use `export SEED.age NAME`. Output goes to stdout by default. Use `--output PATH` to write a private file. Use a symlink-free directory path owned by root or the caller. Any group- or world-writable directory in that path must have the sticky bit set. Derived secrets also need their Nix declaration. For seed recovery, use the configured `seedFile` path within the target filesystem or staging tree.
- `update` evaluates every enabled `nixosConfigurations` member in the current flake. Run it from the configuration repository or pass `--flake` and `--secrets-dir`. Review the complete update before confirming it, or pass `--yes` for unattended updates. The inventory is authoritative. The update removes managed `.age` and `.json` files for undeclared secrets and scopes. Stage the resulting additions, changes, and removals in Git together before building the host. Keep plaintext staging files outside the flake.
- If an interrupted write leaves an `.age` file without its `.json` metadata, rerun `update` with an identity that can decrypt the file and confirm the configured recipients. For noninteractive recovery, review the recipients before passing `--accept-recipient-changes`.
- `update` opens `$VISUAL` or `$EDITOR` for missing `prompt` secrets. For external input, `edit FILE.age --from -` reads from stdin and `--from FILE` reads a mode-restricted file. Editor plaintext lives in a private directory on `/dev/shm`. Agensec directs editor scratch and state there and disables vi-family swap and history. Use a trusted editor and keep disk-backed swap and hibernation disabled while handling secrets. Boot and activation run without prompts.
- An edit that changes the bytes encrypts with a fresh age file key. Recipient-only changes keep the existing file key and encrypted payload, and the batch preview shows changes to both host and collection recipients. A former recipient can still use any seed, plaintext, or age header it already obtained. Revoke that access by migrating the affected credentials to fresh secrets.
- `changeTrigger` is a store file for `restartTriggers` and `reloadTriggers`. It changes when prompt contents, the source seed, or the generator settings change. Templates also track their text and referenced secrets. Recipient-only changes preserve these paths.
- Agensec accepts native hybrid age recipients only. Use `age-plugin-fido2-hmac` 0.6 or newer with its default post-quantum recipient (`age1pq1…`), or `age-plugin-yubikey` 0.6 or newer with `--type tagpq` (`age1tagpq1…`). Export the plugin identity file, pass it with `-i`, and put the plugin on the operator’s `PATH`. Hosts decrypt using their derived age identity without a hardware token. [FIDO2 plugin](https://github.com/olastor/age-plugin-fido2-hmac/releases/tag/v0.6.0), [YubiKey plugin](https://github.com/str4d/age-plugin-yubikey/releases/tag/v0.6.0)

## Install an encrypted root with nixos-anywhere

Declare an operator-exported LUKS passphrase. Set `passwordFile` in the disko LUKS content and let the initrd ask for the passphrase at boot.

```nix
agensec.secrets.luks = {
  generator.password.length = 48;
  install = false;
};
agensec.initrdSsh.enable = true;
boot.initrd.network.enable = true;
boot.initrd.network.ssh.enable = true;
boot.initrd.network.ssh.port = 2222;
boot.initrd.network.ssh.authorizedKeys = [ "ssh-ed25519 …" ];

# In the disko partition's LUKS content
# passwordFile = "/dev/shm/agensec-luks.pass";
```

Use a bootloader that appends initrd secrets, such as systemd-boot, and configure the initrd’s network interface. Before installation, `update` creates the host seed backup and publishes both SSH identities. Use `jq -r .publicKey secrets/host-alpha/initrd-ssh_host_ed25519_key.json` to pin the initrd host key.

```sh
umask 077
stage=$(mktemp -d /dev/shm/agensec.XXXXXX)
trap 'rm -rf -- "$stage"' EXIT

agensec -i "$master" update
git add secrets/
agensec -i "$master" export secrets/host-alpha/seed.age --tmpfs --output "$stage/root/var/lib/agensec/seed"
agensec -i "$master" export secrets/host-alpha/seed.age luks --tmpfs --output "$stage/luks.pass"

nix run github:nix-community/nixos-anywhere -- \
  --flake .#alpha \
  --target-host "$installer" \
  --disk-encryption-keys /dev/shm/agensec-luks.pass "$stage/luks.pass" \
  --extra-files "$stage/root"
```

- The passphrase exists as plaintext only in memory and on tmpfs in this flow. Use an installer with tmpfs at `/dev/shm` and disable disk-backed swap and hibernation while handling the passphrase. `--extra-files` copies only the host seed to the mounted encrypted root. The live installer’s passphrase file disappears on reboot.
- The bootloader installer derives and appends the dedicated initrd SSH key before installing the boot entry. The raw seed and plaintext LUKS passphrase stay out of the initrd and Nix store. An unencrypted boot partition exposes the dedicated initrd SSH key, so protecting the boot chain still matters when sending a passphrase over SSH.
- On a systemd initrd, connect with `ssh -t -p 2222 root@HOST systemd-tty-ask-password-agent --query` and supply the passphrase recovered on the operator machine. The regular SSH host keys are derived after unlocking the root. [nixos-anywhere secret staging](https://github.com/nix-community/nixos-anywhere/blob/main/docs/howtos/secrets.md), [NixOS remote disk unlocking](https://wiki.nixos.org/wiki/Remote_disk_unlocking)

## Checks

- `nix fmt` formats the Nix files. `cargo fmt --check` checks Rust formatting.
- `nix build .#checks.x86_64-linux.rust` tests seed recovery, host keys, collection add and remove, rewrap versus edit, LUKS passphrase handling, and mocked age plugin identities.
- `nix build .#checks.x86_64-linux.nixos` runs the activation VM test, including early secrets, rendered templates, permissions, failed activation, and the bootloader prep hook.

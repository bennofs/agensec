# Agensec

Agensec manages secrets for NixOS. It generates passwords and keys, encrypts values you supply, and installs both as files on your hosts. Use collections to share secrets across hosts.

## Configure

Add Agensec as a flake input and include `agensec.nixosModules.default` in your host’s modules. For example, in a module at the root of your configuration repository:

```nix
{
  networking.hostName = "alpha";

  agensec = {
    enable = true;
    secretsDir = ./secrets;
    masterRecipients = [ "age1pq1…" ]; # Replace with your public age recipient.

    secrets.api-token.generator.prompt = { };
    secrets.database-password.generator.password.length = 48;
  };
}
```

Point services at `config.agensec.secrets.<name>.path` to read a secret.

Generated hex, Base64, passwords, WireGuard keys, and age identities are
installed and exported without an added trailing newline. SSH private keys
keep their OpenSSH file format. Agensec preserves manually supplied secret
files byte for byte.

Templates insert UTF-8 secret text verbatim, including any whitespace. The
same generated password can be embedded in quoted YAML and JSON strings.

```nix
agensec.templates."database.yaml".content = ''
  password: "${config.agensec.placeholder.database-password}"
'';
```

### Collections without hosts

Declare a collection in your configuration flake's outputs to manage its secrets
before any hosts join and after the last host leaves.

```nix
agensecCollections.bootstrap = {
  masterRecipients = [ "age1pq1…" ]; # Replace with your public age recipient.
  secrets.api-token.prompt = { };
};
```

The flake contributes its master recipients to the collection alongside the
recipients of any host that declares a secret from the collection. Flake outputs
are optional when hosts already declare the collection's secrets.

```nix
agensec.secrets.bootstrap-token = {
  collection = "bootstrap";
  name = "api-token";
  generator.prompt = { };
};
```

With this declaration, Agensec reads `collection-bootstrap/api-token.age` and
installs it at `config.agensec.secrets.bootstrap-token.path` (by default
`/run/secrets/bootstrap-token`). Templates use
`config.agensec.placeholder.bootstrap-token`. Omit `name` when the repository and
local names match. Omit `collection` for a host-local secret. All declarations
of a given secret must use the same generator and options.

## Use

Run these commands from your NixOS flake directory. On first setup, `update` opens your editor for the API token.

```sh
agensec update
git add secrets/
agensec -i /secure/master.agekey export secrets/host-alpha/seed.age --output /secure/staging/seed
```

NixOS builds fail during evaluation if an installed prompt secret or a derived
collection secret's encrypted seed is missing from `agensec.secretsDir`.

With the same generator settings, `agensec update` reconciles existing records
using the same seeds and key material. Activate the host with the updated
Agensec package to regenerate installed files without the added newline.

On first install, provision the exported seed as the root-only file `/var/lib/agensec/seed` on the host. Keep it outside Git. To change the API token later, run:

```sh
agensec -i /secure/master.agekey edit secrets/host-alpha/api-token.age
```

By default, `update`, `edit`, and `export` look for
`$XDG_CONFIG_HOME/agensec/identity.age`. When `XDG_CONFIG_HOME` is unset, empty,
or relative, the default is `~/.config/agensec/identity.age`. If `identity.age`
is missing, agensec looks for `identity.txt` in the same directory. Pass one or
more `-i` options to select other identity files.

Agensec supports plaintext identity files and passphrase-encrypted age identity
files in binary or armored format. It prompts for the passphrase when loading an
encrypted identity. To supply it via a command, set `AGENSEC_PASSWORD_CMD` to a
shell command that prints the passphrase to stdout and exits successfully.
Agensec removes a single trailing newline (LF or CRLF).

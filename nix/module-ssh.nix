{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.agensec;
  ssh = config.services.openssh;
  keys = {
    ssh_host_ed25519_key = {
      type = "ed25519";
      algorithm = "ssh-ed25519";
    };
    ssh_host_ecdsa_key = {
      type = "ecdsa";
      algorithm = "ecdsa-sha2-nistp*";
    };
    ssh_host_rsa_key = {
      type = "rsa";
      algorithm = "ssh-rsa";
    };
  };
  installHostKeys = pkgs.writeShellScript "agensec-install-ssh-host-keys" ''
    set -eu
    export PATH=${
      lib.makeBinPath [
        pkgs.coreutils
        pkgs.diffutils
        ssh.package
      ]
    }

    files=(${lib.concatMapStringsSep " " (name: "${name} ${name}.pub") (lib.attrNames keys)})
    stage=
    replacing=false

    cleanup() {
      local status=$? file restore_failed=false
      if (( status != 0 )); then
        echo "Agensec failed to install SSH host keys" >&2
        if "$replacing"; then
          for file in "''${files[@]}"; do
            # A missing staging file was already renamed into place.
            if [[ ! -e "$stage/$file" ]]; then
              if [[ -e "$stage/previous/$file" || -L "$stage/previous/$file" ]]; then
                mv --no-copy -fT -- "$stage/previous/$file" "$file" || restore_failed=true
              else
                rm -f -- "$file" || restore_failed=true
              fi
            fi
          done
        fi
      fi
      if "$restore_failed"; then
        echo "Agensec could not roll back all SSH host keys. Backups are in /etc/ssh/$stage/previous" >&2
      elif [[ -n "$stage" ]]; then
        rm -rf -- "$stage"
      fi
    }
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM

    mkdir -p -m 0755 /etc/ssh
    cd /etc/ssh
    stage=$(mktemp -d .agensec-host-keys.XXXXXXXX)
    mkdir -- "$stage/previous"

    stage_key() {
      local name=$1 source=$2 algorithm=$3 key_type
      install -o root -g root -m 0600 -- "$source" "$stage/$name"
      ssh-keygen -y -P "" -f "$stage/$name" > "$stage/$name.pub"
      if ! read -r key_type _ < "$stage/$name.pub" || [[ "$key_type" != $algorithm ]]; then
        echo "Agensec SSH host key $name has the wrong type (expected $algorithm)" >&2
        return 1
      fi
      chown root:root -- "$stage/$name.pub"
      chmod 0644 -- "$stage/$name.pub"
    }
    ${lib.concatStrings (
      lib.mapAttrsToList (name: key: ''
        stage_key ${name} ${lib.escapeShellArg cfg.secrets.${name}.path} ${lib.escapeShellArg key.algorithm}
      '') keys
    )}

    # Keep the original inodes available until all same-filesystem renames succeed.
    for file in "''${files[@]}"; do
      if [[ -e "$file" || -L "$file" ]]; then
        ln -PT -- "$file" "$stage/previous/$file"
      fi
    done

    changed=false
    for file in "''${files[@]}"; do
      if ! cmp -s -- "$stage/$file" "$file"; then
        changed=true
      fi
    done

    replacing=true
    for file in "''${files[@]}"; do
      mv --no-copy -fT -- "$stage/$file" "$file"
    done
    replacing=false

    ${lib.optionalString (ssh.enable && !ssh.startWhenNeeded) ''
      # At boot sshd is ordered after key generation. An active daemon needs a reload.
      if "$changed" && ${pkgs.systemd}/bin/systemctl is-active --quiet sshd.service; then
        ${pkgs.systemd}/bin/systemctl reload --no-block sshd.service ||
          echo "Agensec could not reload sshd after installing SSH host keys" >&2
      fi
    ''}
  '';
in
{
  options.agensec.sshHostKeys = lib.mkOption {
    type = lib.types.bool;
    default = config.services.openssh.enable;
    description = "Derive Ed25519, ECDSA and RSA host keys for the running system.";
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        agensec.secrets = lib.mapAttrs (_: key: {
          generator."${key.type}-ssh" = { };
          install = cfg.sshHostKeys;
          mode = "0600";
        }) keys;
      }

      (lib.mkIf cfg.sshHostKeys {
        services.openssh = {
          generateHostKeys = true;
          hostKeys = lib.mkForce (
            lib.mapAttrsToList (
              name: key:
              {
                inherit (key) type;
                path = "/etc/ssh/${name}";
              }
              // lib.optionalAttrs (key.type == "rsa") { bits = 4096; }
            ) keys
          );
        };

        # A failed copy is logged while the activation and native key generation remain independent.
        systemd.services.agensec-secrets.serviceConfig.ExecStartPost = lib.mkAfter [
          "-${installHostKeys}"
        ];
        systemd.services.sshd-keygen.after = [ "agensec-secrets.service" ];
      })
    ]
  );
}

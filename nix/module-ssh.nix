{ config, lib, ... }:
let
  cfg = config.agensec;
  keys = {
    ssh_host_ed25519_key = "ed25519";
    ssh_host_ecdsa_key = "ecdsa";
    ssh_host_rsa_key = "rsa";
  };
in
{
  options.agensec.sshHostKeys = lib.mkOption {
    type = lib.types.bool;
    default = config.services.openssh.enable;
    description = "Derive Ed25519, ECDSA and RSA host keys for the running system.";
  };

  config = lib.mkIf cfg.enable {
    agensec.secrets = lib.mapAttrs (_: type: {
      generator."${type}-ssh" = { };
      install = cfg.sshHostKeys;
      mode = "0600";
    }) keys;

    services.openssh = lib.mkIf cfg.sshHostKeys {
      generateHostKeys = false;
      hostKeys = lib.mkForce (
        lib.mapAttrsToList (name: type: {
          inherit type;
          inherit (cfg.secrets.${name}) path;
        }) keys
      );
    };

    environment.etc = lib.mkIf cfg.sshHostKeys (
      lib.mapAttrs' (
        name: _:
        lib.nameValuePair "ssh/${name}.pub" {
          text = "${cfg.secrets.${name}.meta.publicKey}\n";
        }
      ) (lib.filterAttrs (name: _: cfg.secrets.${name}.meta ? publicKey) keys)
    );
  };
}

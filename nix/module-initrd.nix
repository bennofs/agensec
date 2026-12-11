{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.agensec;
  name = "initrd-ssh_host_ed25519_key";
  keyDirectory = cfg.initrdSsh.keyDirectory;
  keyPath = "${keyDirectory}/ssh_host_ed25519_key";
  useKey =
    cfg.enable
    && cfg.initrdSsh.enable
    && config.boot.initrd.network.enable
    && config.boot.initrd.network.ssh.enable;
in
{
  options.agensec.initrdSsh = {
    enable = lib.mkEnableOption "provisioning and configuring a dedicated derived host key for initrd SSH";
    keyDirectory = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/agensec/initrd";
      description = "Root-only directory used by the bootloader installer for the derived initrd SSH key.";
    };
  };

  # Bootloader installation can precede the first runtime secret generation.
  options.system.build.installBootLoader = lib.mkOption {
    apply =
      install:
      if !useKey then
        install
      else
        pkgs.writeShellScript "agensec-install-bootloader" ''
          set -eu
          ${lib.getExe cfg.package} derive-file ${lib.escapeShellArg config.networking.hostName} \
            --name ${lib.escapeShellArg name} \
            --generator ${lib.escapeShellArg (builtins.toJSON cfg.secrets.${name}.generator)} \
            --seed-file ${lib.escapeShellArg cfg.seedFile} \
            --output ${lib.escapeShellArg keyPath}
          exec ${lib.escapeShellArg (toString install)} "$@"
        '';
  };

  config = lib.mkIf cfg.enable {
    agensec.secrets.${name} = {
      generator.ed25519-ssh = { };
      install = false;
    };

    boot.initrd.network.ssh.hostKeys = lib.mkIf cfg.initrdSsh.enable [ keyPath ];
    environment.etc."ssh/${name}.pub" = lib.mkIf (
      cfg.initrdSsh.enable && cfg.secrets.${name}.meta ? publicKey
    ) { text = "${cfg.secrets.${name}.meta.publicKey}\n"; };

    assertions = [
      {
        assertion =
          lib.hasPrefix "/" keyDirectory
          && !lib.hasPrefix "${builtins.storeDir}/" keyDirectory
          && builtins.getContext keyDirectory == { };
        message = "Agensec initrd SSH keyDirectory must be an absolute path outside the Nix store.";
      }
      {
        assertion = !useKey || config.boot.loader.supportsInitrdSecrets;
        message = "Agensec initrd SSH needs a bootloader that appends initrd secrets outside the Nix store.";
      }
    ];
  };
}

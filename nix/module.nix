{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib)
    mkEnableOption
    mkIf
    mkMerge
    mkOption
    types
    ;
  cfg = config.agensec;
  host = config.networking.hostName;
  bin = lib.getExe cfg.package;
  seedName = "seed";
  hostIdentity = {
    name = "age";
    generator.age = { };
  };
  reservedNames = [
    seedName
    hostIdentity.name
  ];
  validComponent =
    name: builtins.stringLength name <= 100 && builtins.match "[A-Za-z0-9][A-Za-z0-9_.-]*" name != null;
  accessOptions = {
    owner = mkOption {
      type = types.str;
      default = "root";
      description = "File owner.";
    };
    group = mkOption {
      type = types.str;
      default = "root";
      description = "File group.";
    };
    mode = mkOption {
      type = types.strMatching "0?[0-7]{3}";
      default = "0400";
      description = "Octal file mode.";
    };
  };
  pathOption = mkOption {
    type = types.str;
    readOnly = true;
    description = "Installed path under /run.";
  };
  changeTriggerOption = mkOption {
    type = types.package;
    readOnly = true;
    description = "Store file that changes when the secret contents change. Use with systemd restartTriggers or reloadTriggers.";
  };
  generation = mkOption {
    type = types.ints.positive;
    default = 1;
    description = "Increment to rotate the derived secret.";
  };
  entropyBytes = mkOption {
    type = types.ints.between 1 1048576;
    default = 32;
    description = "Number of derived bytes before encoding.";
  };
  generatorTag =
    description: options:
    mkOption {
      inherit description;
      type = types.submodule { inherit options; };
    };
  secretFile =
    collection: name:
    if collection == null then "host-${host}/${name}" else "collection-${collection}/${name}";
  file = name: "${toString cfg.secretsDir}/${name}";
  hasFile = name: cfg.secretsDir != null && builtins.pathExists (file name);
  metadataFor =
    name:
    let
      path = "${name}.json";
    in
    if hasFile path then builtins.fromJSON (builtins.readFile (file path)) else { };

  sourceFor =
    name:
    if hasFile "${name}.age" then
      builtins.path {
        path = file "${name}.age";
        name = "${baseNameOf name}.age";
      }
    else
      throw "Agensec is missing ${name}.age in agensec.secretsDir. Run agensec update and add the encrypted file to your Nix configuration source.";

  secretType = types.submodule (
    { name, config, ... }:
    let
      relative = secretFile config.collection config.name;
    in
    {
      options = accessOptions // {
        name = mkOption {
          type = types.str;
          default = name;
          description = "Secret name in the repository. Defaults to the attribute name.";
        };
        collection = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "Shared collection to read the secret from. Null selects the host-local repository.";
        };
        path = pathOption;
        meta = mkOption {
          type = types.attrsOf types.anything;
          readOnly = true;
          description = "Public metadata recorded by agensec update, or an empty attribute set before publication.";
        };
        changeTrigger = changeTriggerOption;
        install = mkOption {
          type = types.bool;
          default = true;
          description = "Install this secret into the runtime generation. Disable for installer-only secrets.";
        };
        neededForUsers = mkOption {
          type = types.bool;
          default = false;
          description = "Install before user creation with root-only access.";
        };
        generator = mkOption {
          description = "Deterministic generator or editor-backed prompt.";
          type = types.attrTag {
            prompt = generatorTag "Externally supplied content." { };
            bytes = generatorTag "Raw bytes." { inherit generation entropyBytes; };
            hex = generatorTag "Hex-encoded bytes." { inherit generation entropyBytes; };
            base64 = generatorTag "Base64-encoded bytes." { inherit generation entropyBytes; };
            password = generatorTag "Alphanumeric password." {
              inherit generation;
              length = mkOption {
                type = types.ints.between 1 1048576;
                default = 32;
                description = "Number of characters.";
              };
            };
            ed25519-ssh = generatorTag "Ed25519 SSH key pair." { inherit generation; };
            ecdsa-ssh = generatorTag "ECDSA SSH key pair." { inherit generation; };
            rsa-ssh = generatorTag "RSA SSH key pair." { inherit generation; };
            x25519-wg = generatorTag "WireGuard key pair." { inherit generation; };
            age = generatorTag "Hybrid post-quantum age identity." { inherit generation; };
          };
          default.password = { };
        };
      };
      config = {
        path = "${if config.neededForUsers then cfg.usersPath else cfg.secretsPath}/${name}";
        meta = metadataFor relative;
        changeTrigger = pkgs.writeText "${name}-change-trigger" (
          builtins.toJSON (
            {
              inherit (config) generator;
              inherit relative;
            }
            # The output format can change independently of the seed and generator options.
            // lib.optionalAttrs (lib.any (kind: builtins.hasAttr kind config.generator) [
              "hex"
              "base64"
              "password"
              "x25519-wg"
              "age"
            ]) { trailingNewline = false; }
            // lib.optionalAttrs (config.meta ? payloadHash) { inherit (config.meta) payloadHash; }
          )
        );
      };
    }
  );
  declarations = lib.filterAttrs (_: secret: secret.install) cfg.secrets;
  hasEarly = lib.any (secret: secret.neededForUsers) (lib.attrValues declarations);
  collectionSecrets = lib.groupBy (secret: secret.collection) (
    lib.filter (secret: secret.collection != null) (lib.attrValues cfg.secrets)
  );
  inventorySecrets =
    secrets:
    lib.mapAttrs (
      name: definitions:
      let
        generators = lib.unique (map (secret: secret.generator) definitions);
      in
      if lib.length generators == 1 then
        lib.head generators
      else
        throw "Conflicting Agensec generators for ${secretFile (lib.head definitions).collection name}"
    ) (lib.groupBy (secret: secret.name) secrets);
  templates = lib.mapAttrs (name: template: {
    inherit (template)
      content
      owner
      group
      mode
      ;
    placeholders = lib.filterAttrs (_: token: lib.hasInfix token template.content) cfg.placeholder;
  }) cfg.templates;
  manifest = pkgs.writeText "agensec-${host}.json" (
    builtins.toJSON {
      hostname = host;
      identityName = hostIdentity.name;
      identityGenerator = hostIdentity.generator;
      inherit (cfg)
        seedFile
        runtimeDir
        secretsPath
        usersPath
        keepGenerations
        ;
      inherit templates;
      secrets = lib.mapAttrs (
        _: secret:
        let
          prompt = secret.generator ? prompt;
        in
        {
          inherit (secret) name collection;
          inherit (secret)
            generator
            owner
            group
            mode
            neededForUsers
            ;
          source = if prompt then sourceFor (secretFile secret.collection secret.name) else null;
          encryptedSeed =
            if secret.collection == null || prompt then
              null
            else
              sourceFor (secretFile secret.collection seedName);
        }
      ) declarations;
    }
  );
  sysusers = config.systemd.sysusers.enable;
  userServices =
    lib.optional sysusers "systemd-sysusers.service"
    ++ lib.optional config.services.userborn.enable "userborn.service";
  earlyExec = "${bin} activate ${manifest} --early";
  mkUnit = exec: {
    unitConfig = {
      DefaultDependencies = false;
      RequiresMountsFor = [ cfg.seedFile ];
    };
    serviceConfig = {
      Type = "oneshot";
      ExecStart = exec;
      RemainAfterExit = true;
      UMask = "0077";
    };
  };
  runtimePath =
    value:
    lib.hasPrefix "/" value
    && !lib.hasPrefix "${builtins.storeDir}/" value
    && builtins.getContext value == { };
in
{
  imports = [
    ./module-ssh.nix
    ./module-initrd.nix
  ];

  options = {
    agensec = {
      enable = mkEnableOption "Agensec secret installation";
      package = mkOption {
        type = types.package;
        default = pkgs.callPackage ./package.nix { };
        description = "Agensec package.";
      };
      secretsDir = mkOption {
        type = types.nullOr types.path;
        default = null;
        description = "Repository directory containing age files, metadata and public keys.";
      };
      masterRecipients = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Hybrid age recipients that can recover this host's secrets.";
      };
      seedFile = mkOption {
        type = types.str;
        default = "/var/lib/agensec/${seedName}";
        description = "Locally provisioned 32-byte root seed outside the Nix store.";
      };
      runtimeDir = mkOption {
        type = types.str;
        default = "/run/agensec";
        description = "Directory holding secret generations on tmpfs.";
      };
      keepGenerations = mkOption {
        type = types.ints.unsigned;
        default = 2;
        description = "Number of generations to keep per activation phase, including the current generation. Set to 0 to disable pruning.";
      };
      secretsPath = mkOption {
        type = types.str;
        default = "/run/secrets";
        description = "Stable path to the regular secret generation.";
      };
      usersPath = mkOption {
        type = types.str;
        default = "/run/secrets-for-users";
        description = "Stable path to the early secret generation.";
      };
      secrets = mkOption {
        type = types.attrsOf secretType;
        default = { };
        description = "Host-local and shared secrets, keyed by their local names.";
      };
      templates = mkOption {
        type = types.attrsOf (
          types.submodule (
            { name, ... }: {
              options = accessOptions // {
                path = pathOption;
                changeTrigger = changeTriggerOption;
                content = mkOption {
                  type = types.lines;
                  description = "Text containing Agensec placeholders.";
                };
              };
              config = {
                path = "${cfg.secretsPath}/rendered/${name}";
                changeTrigger = pkgs.writeText "agensec-template-${name}-change-trigger" (
                  builtins.toJSON {
                    inherit (templates.${name}) content;
                    secrets = lib.mapAttrs (key: _: declarations.${key}.changeTrigger) templates.${name}.placeholders;
                  }
                );
              };
            }
          )
        );
        default = { };
        description = "Templates rendered from runtime secret contents.";
      };
      placeholder = mkOption {
        type = types.attrsOf types.str;
        readOnly = true;
        default = lib.mapAttrs (name: _: "<AGENSEC:${builtins.hashString "sha256" name}>") declarations;
        description = "Template placeholders keyed by local secret name.";
      };
      inventory = mkOption {
        type = types.raw;
        readOnly = true;
        default =
          if !cfg.enable then
            null
          else
            {
              hostname = host;
              inherit (cfg) masterRecipients;
              identityName = hostIdentity.name;
              secrets = {
                ${hostIdentity.name} = hostIdentity.generator;
              }
              // inventorySecrets (lib.filter (secret: secret.collection == null) (lib.attrValues cfg.secrets));
              collections = lib.mapAttrs (_: secrets: {
                secrets = inventorySecrets secrets;
              }) collectionSecrets;
            };
        description = "Public inventory consumed by the Agensec CLI.";
      };
    };
  };
  config = mkIf cfg.enable (mkMerge [
    {
      assertions = [
        {
          assertion = cfg.masterRecipients != [ ];
          message = "Agensec needs at least one master recipient.";
        }
        {
          assertion = lib.all runtimePath [
            cfg.seedFile
            cfg.runtimeDir
            cfg.secretsPath
            cfg.usersPath
          ];
          message = "Agensec runtime paths must be absolute strings outside the Nix store.";
        }
        {
          assertion = cfg.secretsPath != cfg.usersPath;
          message = "Agensec regular and early secrets paths must differ.";
        }
        {
          assertion =
            lib.all validComponent (lib.attrNames cfg.secrets ++ lib.attrNames cfg.templates)
            && !(declarations ? rendered);
          message = "Agensec local secret and template names must be safe, and installed secret names cannot be rendered.";
        }
        {
          assertion = !hasEarly || !sysusers || config.users.mutableUsers;
          message = "Agensec neededForUsers with systemd-sysusers requires users.mutableUsers.";
        }
      ]
      ++ lib.mapAttrsToList (name: secret: {
        assertion =
          !secret.neededForUsers
          || (
            secret.owner == "root" && secret.group == "root" && builtins.match "0?[0-7]00" secret.mode != null
          );
        message = "Agensec early secret ${name} must be root-only.";
      }) declarations;
      environment.systemPackages = [ cfg.package ];
      systemd.services.agensec-secrets = mkUnit "${bin} activate ${manifest}" // {
        after = [ "local-fs.target" ] ++ userServices ++ lib.optional hasEarly "agensec-users.service";
        before = [
          "sysinit.target"
          "sysinit-reactivation.target"
          "shutdown.target"
        ];
        wants = lib.optional (cfg.keepGenerations > 0) "agensec-cleanup.service";
        wantedBy = [ "sysinit.target" ];
        requiredBy = [ "sysinit-reactivation.target" ];
        conflicts = [ "shutdown.target" ];
      };
    }
    (mkIf (cfg.keepGenerations > 0) {
      systemd.services.agensec-cleanup = {
        after = [ "agensec-secrets.service" ];
        requisite = [ "agensec-secrets.service" ];
        serviceConfig = {
          Type = "oneshot";
          ExecStart = "${bin} cleanup ${manifest}";
          UMask = "0077";
        };
      };
    })
    (mkIf (hasEarly && userServices == [ ]) {
      system.activationScripts.agensecUsers = lib.stringAfter [ "specialfs" ] earlyExec;
      system.activationScripts.users.deps = [ "agensecUsers" ];
    })
    (mkIf (hasEarly && userServices != [ ]) {
      systemd.services.agensec-users = mkUnit earlyExec // {
        before = userServices;
        requiredBy = userServices;
      };
    })
  ]);
}

{ pkgs, module }:
pkgs.testers.runNixOSTest {
  name = "agensec-activation";
  requiredFeatures.kvm = false;
  nodes.machine =
    {
      config,
      lib,
      pkgs,
      ...
    }:
    {
      imports = [ module ];
      agensec = {
        enable = true;
        masterRecipients = [ "fixture-only" ];
        sshHostKeys = true;
        initrdSsh.enable = true;
        secrets = {
          early.neededForUsers = true;
          token = {
            owner = "worker";
            group = "workers";
            mode = "0440";
          };
        };
        templates.config.content = "token=${config.agensec.placeholder.token}";
      };
      boot.loader.supportsInitrdSecrets = lib.mkOverride 5 true;
      boot.initrd.compressor = "zstd";
      services.openssh.enable = true;
      boot.initrd.network.enable = true;
      boot.initrd.network.ssh.enable = true;
      # The VM direct-boots before the test runs the bootloader appender.
      boot.initrd.systemd.services.sshd.unitConfig.ConditionPathExists = [
        "/var/lib/agensec/initrd/ssh_host_ed25519_key"
      ];
      boot.initrd.network.ssh.authorizedKeys = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICQVhBuUsvH8KudfFxdV/2XqM5TnfgqaACm31drd0SyQ test"
      ];
      system.build.installBootLoader = lib.mkForce (
        pkgs.writeShellScript "inspect-initrd-key" ''
          set -eu
          test -s /var/lib/agensec/initrd/ssh_host_ed25519_key
          test "$(stat -c %a /var/lib/agensec/initrd/ssh_host_ed25519_key)" = 600
          TMPDIR=/run ${config.system.build.initialRamdiskSecretAppender}/bin/append-initrd-secrets /run/agensec-initrd.cpio.zst
          ${pkgs.zstd}/bin/zstd -dc /run/agensec-initrd.cpio.zst | ${pkgs.cpio}/bin/cpio -it > /run/agensec-initrd-files
          touch /run/agensec-bootloader-ran
        ''
      );
      environment.etc."agensec/test-bootloader".source = config.system.build.installBootLoader;
      environment.etc."agensec/initrd-secrets".text = builtins.toJSON config.boot.initrd.secrets;
      system.activationScripts.testSeed = lib.stringAfter [ "specialfs" ] ''
        install -d -m 0700 /var/lib/agensec
        if [ ! -e /var/lib/agensec/seed ]; then
          (umask 077; head -c 32 /dev/zero > /var/lib/agensec/seed)
        fi
      '';
      system.activationScripts.agensecUsers.deps = [ "testSeed" ];
      system.activationScripts.checkEarly = lib.stringAfter [ "agensecUsers" ] ''
        test -s ${config.agensec.secrets.early.path}
      '';
      system.activationScripts.users.deps = [ "checkEarly" ];
      users.groups.workers = { };
      users.users.worker = {
        isSystemUser = true;
        group = "workers";
      };
      systemd.services.consumer = {
        wantedBy = [ "multi-user.target" ];
        after = [ "agensec-secrets.service" ];
        restartTriggers = [ config.agensec.secrets.token.changeTrigger ];
        reloadTriggers = [ config.agensec.templates.config.changeTrigger ];
        serviceConfig = {
          Type = "oneshot";
          User = "worker";
          RemainAfterExit = true;
          ExecStart = "${pkgs.coreutils}/bin/test -s ${config.agensec.secrets.token.path}";
        };
      };
    };
  testScript = ''
    machine.start()
    machine.wait_for_unit("consumer.service")
    machine.wait_for_unit("sshd.service")
    machine.succeed("test -L /run/secrets-for-users && test -L /run/secrets")
    machine.succeed("test $(stat -c '%U:%G:%a' /run/secrets-for-users/early) = root:root:400")
    machine.succeed("test $(stat -c '%U:%G:%a' /run/secrets/token) = worker:workers:440")
    machine.succeed("test $(stat -c '%U:%G:%a' /run/secrets/ssh_host_ed25519_key) = root:root:600")
    machine.succeed("""
        set -eu
        ssh-keyscan -T 30 -t ed25519 127.0.0.1 > /run/ssh-keyscan
        awk '$2 == "ssh-ed25519" { print $2, $3 }' /run/ssh-keyscan > /run/served-key
        test -s /run/served-key
        ssh-keygen -y -f /run/secrets/ssh_host_ed25519_key > /run/installed-key
        awk '$1 == "ssh-ed25519" { print $1, $2 }' /run/installed-key | cmp - /run/served-key
    """)
    machine.succeed("(printf token=; cat /run/secrets/token) | cmp - /run/secrets/rendered/config")
    machine.succeed("readlink /run/secrets > /run/first-secret-generation; readlink /run/secrets-for-users > /run/early-secret-generation")
    machine.succeed("systemctl restart agensec-secrets; test -s \"$(cat /run/first-secret-generation)/token\"; test \"$(cat /run/first-secret-generation)\" != \"$(readlink /run/secrets)\"")
    machine.succeed("readlink /run/secrets > /run/generation-before-failure; chmod 644 /var/lib/agensec/seed")
    machine.fail("systemctl restart agensec-secrets")
    machine.succeed("readlink /run/secrets | cmp - /run/generation-before-failure; chmod 600 /var/lib/agensec/seed; systemctl restart agensec-secrets")
    machine.succeed("systemctl start agensec-cleanup")
    machine.succeed("test ! -e \"$(cat /run/first-secret-generation)\"; test -s \"$(cat /run/generation-before-failure)/token\"; readlink /run/secrets-for-users | cmp - /run/early-secret-generation")
    machine.succeed("/etc/agensec/test-bootloader && test -e /run/agensec-bootloader-ran")
    machine.succeed("grep -q /var/lib/agensec/initrd/ssh_host_ed25519_key /etc/agensec/initrd-secrets")
    machine.succeed("grep -q ssh_host_ed25519_key /run/agensec-initrd-files")
    machine.fail("grep -E 'agensec/seed|luks.pass|ssh_host_rsa_key|ssh_host_ecdsa_key' /run/agensec-initrd-files")
    machine.succeed("test \"$(ssh-keygen -y -f /var/lib/agensec/initrd/ssh_host_ed25519_key)\" != \"$(ssh-keygen -y -f /run/secrets/ssh_host_ed25519_key)\"")
  '';
}

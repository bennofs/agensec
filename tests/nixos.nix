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
      systemd.services.agensec-secrets.serviceConfig.ExecStartPost = lib.mkBefore [
        (pkgs.writeShellScript "corrupt-staged-ssh-input" ''
          if [ -e /run/test-invalid-ssh-key ]; then
            # Supply a valid key of the wrong type after the first two valid inputs.
            ${pkgs.coreutils}/bin/cp /run/secrets/ssh_host_ed25519_key /run/secrets/ssh_host_rsa_key
          fi
        '')
      ];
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
    check_host_keys = """
        set -eu
        for type in ed25519 ecdsa rsa; do
            key=/etc/ssh/ssh_host_''${type}_key
            test -f "$key"
            test ! -L "$key"
            test -f "$key.pub"
            test ! -L "$key.pub"
            test "$(stat -c '%U:%G:%a' "$key")" = root:root:600
            test "$(stat -c '%U:%G:%a' "$key.pub")" = root:root:644
            ssh-keygen -y -f "$key" > /run/public-from-private
            cut -d ' ' -f 1,2 "$key.pub" | cmp - <(cut -d ' ' -f 1,2 /run/public-from-private)
        done
    """
    check_served_keys = """
        set -eu
        ssh-keyscan -T 5 -t ed25519,ecdsa,rsa 127.0.0.1 > /run/ssh-keyscan
        for type in ed25519 ecdsa rsa; do
            public=/etc/ssh/ssh_host_''${type}_key.pub
            key_type=$(cut -d ' ' -f 1 "$public")
            awk -v type="$key_type" '$2 == type { print $2, $3 }' /run/ssh-keyscan > /run/served-key
            cut -d ' ' -f 1,2 "$public" | cmp - /run/served-key
        done
    """
    check_deterministic_keys = """
        set -eu
        for type in ed25519 ecdsa rsa; do
            key=ssh_host_''${type}_key
            cmp "/run/secrets/$key" "/etc/ssh/$key"
        done
    """

    machine.start()
    machine.wait_for_unit("consumer.service")
    machine.wait_for_unit("sshd.service")
    machine.succeed("test -L /run/secrets-for-users && test -L /run/secrets")
    machine.succeed("test $(stat -c '%U:%G:%a' /run/secrets-for-users/early) = root:root:400")
    machine.succeed("test $(stat -c '%U:%G:%a' /run/secrets/token) = worker:workers:440")
    machine.succeed("test $(stat -c '%U:%G:%a' /run/secrets/ssh_host_ed25519_key) = root:root:600")
    with subtest("Successful activation installs and serves all deterministic key pairs"):
        machine.succeed(check_host_keys, check_deterministic_keys, check_served_keys)
        machine.succeed("sha256sum /etc/ssh/ssh_host_*_key* > /run/deterministic-host-keys")
    machine.succeed("(printf token=; cat /run/secrets/token) | cmp - /run/secrets/rendered/config")
    machine.succeed("readlink /run/secrets > /run/first-secret-generation; readlink /run/secrets-for-users > /run/early-secret-generation")
    machine.succeed("systemctl restart agensec-secrets; test -s \"$(cat /run/first-secret-generation)/token\"; test \"$(cat /run/first-secret-generation)\" != \"$(readlink /run/secrets)\"")
    machine.succeed("readlink /run/secrets > /run/generation-before-failure; chmod 644 /var/lib/agensec/seed")
    with subtest("Failed activation preserves existing key files"):
        machine.succeed("stat -c '%i %n' /etc/ssh/ssh_host_*_key* > /run/host-key-inodes")
        machine.fail("systemctl restart agensec-secrets sshd")
        machine.wait_for_unit("sshd.service")
        machine.succeed("systemctl is-failed --quiet agensec-secrets")
        machine.succeed("readlink /run/secrets | cmp - /run/generation-before-failure")
        machine.succeed("stat -c '%i %n' /etc/ssh/ssh_host_*_key* | cmp - /run/host-key-inodes")
        machine.succeed("sha256sum -c /run/deterministic-host-keys", check_served_keys)

    with subtest("Failed activation without host keys falls back to native key generation"):
        machine.succeed("systemctl stop sshd; rm /etc/ssh/ssh_host_*_key*")
        machine.fail("systemctl restart agensec-secrets sshd")
        machine.wait_for_unit("sshd.service")
        machine.succeed("systemctl is-failed --quiet agensec-secrets")
        machine.succeed(check_host_keys, check_served_keys)
        machine.succeed("""
            set -eu
            for type in ed25519 ecdsa rsa; do
                key=ssh_host_''${type}_key
                if cmp -s "/run/secrets/$key" "/etc/ssh/$key"; then exit 1; fi
            done
            sha256sum /etc/ssh/ssh_host_*_key* > /run/fallback-host-keys
        """)

    with subtest("An invalid staged key leaves every fallback key intact"):
        machine.succeed("chmod 600 /var/lib/agensec/seed; touch /run/test-invalid-ssh-key")
        machine.succeed("systemctl restart agensec-secrets")
        machine.succeed("journalctl -u agensec-secrets --grep 'ssh_host_rsa_key has the wrong type' | grep -q ssh_host_rsa_key")
        machine.succeed("sha256sum -c /run/fallback-host-keys", check_served_keys)

    machine.succeed("systemctl start agensec-cleanup")
    machine.succeed("set -e; test ! -e \"$(cat /run/first-secret-generation)\"; test -s \"$(cat /run/generation-before-failure)/token\"; readlink /run/secrets-for-users | cmp - /run/early-secret-generation")

    with subtest("Recovery restores deterministic key pairs and reloads the running daemon"):
        machine.succeed("rm /run/test-invalid-ssh-key; systemctl restart agensec-secrets")
        machine.succeed(check_host_keys, check_deterministic_keys, "sha256sum -c /run/deterministic-host-keys")
        machine.wait_until_succeeds(check_served_keys)

    machine.succeed("/etc/agensec/test-bootloader && test -e /run/agensec-bootloader-ran")
    machine.succeed("grep -q /var/lib/agensec/initrd/ssh_host_ed25519_key /etc/agensec/initrd-secrets")
    machine.succeed("grep -q ssh_host_ed25519_key /run/agensec-initrd-files")
    machine.fail("grep -E 'agensec/seed|luks.pass|ssh_host_rsa_key|ssh_host_ecdsa_key' /run/agensec-initrd-files")
    machine.succeed("test \"$(ssh-keygen -y -f /var/lib/agensec/initrd/ssh_host_ed25519_key)\" != \"$(ssh-keygen -y -f /run/secrets/ssh_host_ed25519_key)\"")
  '';
}

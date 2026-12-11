{
  description = "Deterministic NixOS secrets backed by post-quantum age";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      eachSystem = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
      pkgsFor = system: nixpkgs.legacyPackages.${system};
    in
    {
      packages = eachSystem (system: {
        default = (pkgsFor system).callPackage ./nix/package.nix { };
        agensec = self.packages.${system}.default;
      });
      formatter = eachSystem (system: (pkgsFor system).nixfmt-tree);
      devShells = eachSystem (system: {
        default = (pkgsFor system).mkShell {
          packages = with pkgsFor system; [
            cargo
            rustc
            rustfmt
            clippy
            nixfmt
            openssh
            cryptsetup
          ];
        };
      });
      nixosModules.default = { pkgs, ... }: {
        imports = [ ./nix/module.nix ];
        agensec.package = nixpkgs.lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      };
      checks = eachSystem (system: {
        rust = self.packages.${system}.default;
        nixos = import ./tests/nixos.nix {
          pkgs = pkgsFor system;
          module = self.nixosModules.default;
        };
      });
    };
}

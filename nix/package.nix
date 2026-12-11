{
  lib,
  rustPlatform,
  openssh,
  cryptsetup,
}:
rustPlatform.buildRustPackage {
  pname = "agensec";
  version = "0.1.0";
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../src
      (lib.fileset.fileFilter (file: file.hasExt "rs") ../tests)
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;
  nativeCheckInputs = [
    openssh
    cryptsetup
  ];
  meta = {
    description = "Deterministic NixOS secrets backed by post-quantum age";
    mainProgram = "agensec";
    platforms = lib.platforms.linux;
  };
}

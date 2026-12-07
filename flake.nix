{
  description = "sentry-relay - Sentry for Freenet web apps through a sealed inbox contract";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, rust-overlay, flake-utils, ... }:
    {
      # services.sentry-relay: the daemon (see README.md "Running the relay").
      nixosModules.default = import ./nix/module.nix self;
    } // flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; overlays = [ (import rust-overlay) ]; };
        rustToolchain = pkgs.rust-bin.stable.latest.default.override {
          extensions = [ "rust-src" "clippy" "rustfmt" ];
          targets = [ "wasm32-unknown-unknown" ];
        };
        rustPlatform = pkgs.makeRustPlatform { cargo = rustToolchain; rustc = rustToolchain; };
        sentry-relay = rustPlatform.buildRustPackage {
          pname = "sentry-relay";
          version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;
          src = pkgs.lib.cleanSource ./.;
          cargoLock = {
            lockFile = ./Cargo.lock;
            # freenet-shared's sealed-inbox, pinned by rev in Cargo.toml.
            allowBuiltinFetchGit = true;
          };
          cargoBuildFlags = [ "-p" "sentry-relay" "--features" "relay" ];
          cargoTestFlags = [ "--workspace" "--features" "sentry-relay/relay" ];
          # The deploy step for symbolicated wasm frames (README "Readable wasm frames").
          postInstall = "install -Dm755 scripts/wasm-debug-files.sh $out/bin/sentry-wasm-debug-files";
          meta.mainProgram = "sentry-relay";
        };
      in
      {
        packages.default = sentry-relay;
        devShells.default = pkgs.mkShell { buildInputs = [ rustToolchain ]; };
      });
}

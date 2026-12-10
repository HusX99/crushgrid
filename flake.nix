{
  description = "CrushGrid — Distributed multi-node compression and archival CLI (Zstd, Bzip3, PPMd, LZMA2+BCJ, LZ4) with BLAKE3 dedup and AES-256-GCM";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-darwin"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          crushgrid = pkgs.rustPlatform.buildRustPackage {
            pname = "crushgrid";
            version = "1.2.4";
            src = ./.;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            nativeBuildInputs = [
              pkgs.pkg-config
              pkgs.rustPlatform.bindgenHook
            ];

            # Preserve MIT + LGPL-3.0-only (bundled libbzip3) and third-party notices
            postInstall = ''
              install -Dm644 LICENSE "$out/share/doc/crushgrid/LICENSE"
              install -Dm644 README.md "$out/share/doc/crushgrid/README.md"
              install -Dm644 THIRD_PARTY_NOTICES.md "$out/share/doc/crushgrid/THIRD_PARTY_NOTICES.md"
              install -dm755 "$out/share/doc/crushgrid/LICENSES"
              install -Dm644 LICENSES/*.txt "$out/share/doc/crushgrid/LICENSES/"
            '';

            meta = with pkgs.lib; {
              description = "Distributed multi-node compression and archival CLI (Zstd, Bzip3, PPMd, LZMA2+BCJ, LZ4) with BLAKE3 dedup and AES-256-GCM";
              homepage = "https://github.com/HusX99/crushgrid";
              license = [ licenses.mit licenses.lgpl3Only ];
              mainProgram = "crushgrid";
              platforms = platforms.unix;
            };
          };

          default = self.packages.${system}.crushgrid;
        });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.crushgrid}/bin/crushgrid";
        };
      });

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              rustc
              clippy
              rustfmt
              pkg-config
              llvmPackages.libclang
              shellcheck
            ];
            LIBCLANG_PATH = "${pkgs.llvmPackages.libclang.lib}/lib";
          };
        });
    };
}

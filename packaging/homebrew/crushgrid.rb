# Homebrew Formula template for HusX99/homebrew-tap (Formula/crushgrid.rb).
# Populate sha256 values from the corresponding GitHub Release SHA256SUMS.txt.
class Crushgrid < Formula
  desc "Distributed multi-node compression and archival CLI with BLAKE3 dedup and AES-256-GCM"
  homepage "https://github.com/HusX99/crushgrid"
  version "1.2.7"
  license all_of: ["MIT", "LGPL-3.0-only"]

  on_macos do
    on_arm do
      url "https://github.com/HusX99/crushgrid/releases/download/v#{version}/crushgrid-macos-arm64.tar.gz"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/HusX99/crushgrid/releases/download/v#{version}/crushgrid-linux-x86_64-musl.tar.gz"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
    end

    on_arm do
      url "https://github.com/HusX99/crushgrid/releases/download/v#{version}/crushgrid-linux-arm64-musl.tar.gz"
      sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
    end
  end

  def install
    bin.install "crushgrid"
    # Preserve MIT + LGPL-3.0-only (bundled libbzip3) and third-party license notices
    doc.install "LICENSE", "THIRD_PARTY_NOTICES.md", "LICENSES"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/crushgrid --version")

    (testpath/"input").mkpath
    (testpath/"input/sample.txt").write("crushgrid homebrew smoke test\n" * 64)
    system bin/"crushgrid", "pack", testpath/"input", "--local", "-o", testpath/"sample.sqz"
    system bin/"crushgrid", "unpack", testpath/"sample.sqz", "--local", "-o", testpath/"restored"
    assert_equal (testpath/"input/sample.txt").read, (testpath/"restored/sample.txt").read
  end
end

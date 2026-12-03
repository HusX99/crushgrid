# Homebrew Formula template for HusX99/homebrew-tap (Formula/crushgrid.rb).
# Populate sha256 values from the corresponding GitHub Release SHA256SUMS.txt.
class Crushgrid < Formula
  desc "Distributed multi-node compression and archival CLI with BLAKE3 dedup and AES-256-GCM"
  homepage "https://github.com/HusX99/crushgrid"
  version "1.2.0"
  license all_of: ["MIT", "LGPL-3.0-only"]

  on_macos do
    on_arm do
      url "https://github.com/HusX99/crushgrid/releases/download/v#{version}/crushgrid-macos-arm64.tar.gz"
      sha256 "227ab6d3c040238b119af1524057d52206909b242829946c05bf04a89424b567"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/HusX99/crushgrid/releases/download/v#{version}/crushgrid-linux-x86_64-musl.tar.gz"
      sha256 "1d1c226e2a9efeaf2821116d585291ff454cc2ccfef77ef1d3190d9f462d8dcd"
    end

    on_arm do
      url "https://github.com/HusX99/crushgrid/releases/download/v#{version}/crushgrid-linux-arm64-musl.tar.gz"
      sha256 "b370070fd01873bee13f8fa349f18b53c426c6c501a6e5c3f467d61f913d949f"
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

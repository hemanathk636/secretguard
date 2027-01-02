class Secretguard < Formula
  desc "Local terminal secret and privacy guard for developers and AI agents"
  homepage "https://github.com/hemanathk636/secretguard"
  license any_of: ["MIT", "Apache-2.0"]
  version "1.0.3"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/hemanathk636/secretguard/releases/download/v1.0.3/secretguard-aarch64-apple-darwin.tar.gz"
      sha256 "681f66d1af98528e919c73a70858ff77bbb6e9361b63a7dbb0c13234c8828af1"
    else
      url "https://github.com/hemanathk636/secretguard/releases/download/v1.0.3/secretguard-x86_64-apple-darwin.tar.gz"
      sha256 "98774194ec37aa5e8f34460e351a198af1c3996a4ad0eb2f7d8c22582c27853d"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/hemanathk636/secretguard/releases/download/v1.0.3/secretguard-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "a1e2d259e56517ab4de9d8bc294ca02483e99b26eef10871cccb4848cf450dbb"
    else
      odie "Prebuilt Linux ARM64 binaries are not currently published. Build from source with Rust >= 1.88 (cargo build --release --locked)."
    end
  end

  def install
    bin.install "secretguard"
  end

  def caveats
    <<~EOS
      Homebrew verifies the pinned archive SHA-256 checksum only.
      It does NOT run SecretGuard's dual-layer offline Minisign signature and
      GitHub OIDC SLSA provenance verification.
      For full dual-layer verification, use install.sh:
        https://raw.githubusercontent.com/hemanathk636/secretguard/main/install.sh
    EOS
  end

  test do
    system "#{bin}/secretguard", "check", "git status"
  end
end

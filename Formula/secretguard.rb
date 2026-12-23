class Secretguard < Formula
  desc "Sub-millisecond terminal secret and privacy guard for developers and AI agents"
  homepage "https://github.com/hemanathk636/secretguard"
  version "1.0.2"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/hemanathk636/secretguard/releases/download/v1.0.2/secretguard-aarch64-apple-darwin.tar.gz"
      sha256 "b989e680391607fbdd8f875eb424904f495983a333eddf6378badc2887697bd3"
    else
      url "https://github.com/hemanathk636/secretguard/releases/download/v1.0.2/secretguard-x86_64-apple-darwin.tar.gz"
      sha256 "4173dedb62ac21b74deb83ea2d2c03350766ba2e8db69074ebb6aaa50ab6182b"
    end
  end

  on_linux do
    url "https://github.com/hemanathk636/secretguard/releases/download/v1.0.2/secretguard-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "716fc08d2beed5e85de5921e114902b35efd56fd6eaa2e917ab1681af439de15"
  end

  def install
    bin.install "secretguard"
  end

  test do
    system "#{bin}/secretguard", "check", "git status"
  end
end

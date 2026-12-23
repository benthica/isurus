# Homebrew formula starter for Isurus (v3.2.0).
# Replace all REPLACE_WITH_SHA256_* placeholders using SHA256SUMS from the
# corresponding GitHub Release before publishing to a tap or homebrew-core.
#
# Release assets defined in .github/workflows/release.yml:
#   - isurus-macos-arm64.tar.gz   (aarch64-apple-darwin)
#   - isurus-macos-x86_64.tar.gz  (x86_64-apple-darwin)
#   - isurus-linux-arm64.tar.gz   (aarch64-unknown-linux-gnu)
#   - isurus-linux-x86_64.tar.gz  (x86_64-unknown-linux-gnu)
class Isurus < Formula
  desc "Systems language compiler with capability checks, contracts, and C99 codegen"
  homepage "https://benthica.github.io/isurus/"
  version "3.2.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/benthica/isurus/releases/download/v#{version}/isurus-macos-arm64.tar.gz"
      sha256 "REPLACE_WITH_SHA256_MACOS_ARM64"
    end

    on_intel do
      url "https://github.com/benthica/isurus/releases/download/v#{version}/isurus-macos-x86_64.tar.gz"
      sha256 "REPLACE_WITH_SHA256_MACOS_X86_64"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/benthica/isurus/releases/download/v#{version}/isurus-linux-arm64.tar.gz"
      sha256 "REPLACE_WITH_SHA256_LINUX_ARM64"
    end

    on_intel do
      url "https://github.com/benthica/isurus/releases/download/v#{version}/isurus-linux-x86_64.tar.gz"
      sha256 "REPLACE_WITH_SHA256_LINUX_X86_64"
    end
  end

  def install
    bin.install "isurus"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/isurus --version")
  end
end

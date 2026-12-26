# Homebrew formula for Isurus. Update with tools/update_packaging.py, then copy to
# benthica/homebrew-tap as Formula/isurus.rb.
class Isurus < Formula
  desc "Systems language compiler with capability checks, contracts, and C99 codegen"
  homepage "https://benthica.github.io/isurus/"
  version "3.2.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/benthica/isurus/releases/download/v#{version}/isurus-macos-arm64.tar.gz"
      sha256 "38920312c71d711a8022eed40bdde3dfb07c6a674d8ffa4bae82566292e249bf"
    end

    on_intel do
      url "https://github.com/benthica/isurus/releases/download/v#{version}/isurus-macos-x86_64.tar.gz"
      sha256 "ad17c33928c8aba69b047d480514f822b55d558ff7d26ba8fbc91e8620a45a89"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/benthica/isurus/releases/download/v#{version}/isurus-linux-arm64.tar.gz"
      sha256 "6a60be2d431ead1d5e1d9347715dcd48dfd76f27e32a9b962a21612c432b8c23"
    end

    on_intel do
      url "https://github.com/benthica/isurus/releases/download/v#{version}/isurus-linux-x86_64.tar.gz"
      sha256 "0624078b2c71bff6c5a55bff1f346ee45abc4865ab1d0817baf7cb7d9d4a9b75"
    end
  end

  def install
    bin.install "isurus"
  end

  def caveats
    <<~EOS
      `isurus run` and `isurus build` require a C99 compiler (for example,
      Xcode Command Line Tools on macOS, or `gcc`/`clang` on Linux).
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/isurus --version")
  end
end

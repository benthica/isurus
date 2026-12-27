# Homebrew formula for Isurus. Update with tools/update_packaging.py, then copy to
# benthica/homebrew-tap as Formula/isurus.rb.
class Isurus < Formula
  desc "Systems language compiler with capability checks, contracts, and C99 codegen"
  homepage "https://benthica.github.io/isurus/"
  version "3.4.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/benthica/isurus/releases/download/v#{version}/isurus-macos-arm64.tar.gz"
      sha256 "cc6eb658aae9046972a2b60b946542bbd129f471ef1c6ac4f5accf73ad27a291"
    end

    on_intel do
      url "https://github.com/benthica/isurus/releases/download/v#{version}/isurus-macos-x86_64.tar.gz"
      sha256 "c91bcb4dd12d0de47e70a140258c98b76a63d45398c50598e3f69bb10b681c32"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/benthica/isurus/releases/download/v#{version}/isurus-linux-arm64.tar.gz"
      sha256 "72ff083ffcc59fa708516ca66f06e678d196357da410960cfb636385b4d82518"
    end

    on_intel do
      url "https://github.com/benthica/isurus/releases/download/v#{version}/isurus-linux-x86_64.tar.gz"
      sha256 "37e9e5ca19fe99b6641e166bb47591e6b946910f2a730cc35576f32f6332c60e"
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

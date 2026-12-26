class Reproof < Formula
  desc "Zero-dependency binary supply-chain diff and hardening verifier"
  homepage "https://github.com/Uhudsavasindankacanokcu2/reproof"
  version "1.4.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_darwin_arm64.tar.gz"
      sha256 "c7f78681eef61bc4f164c49f47e8574cdf75f60325f9f8e68f9db23510dcb0b3"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_darwin_amd64.tar.gz"
      sha256 "acf55ab692c1e25a2865803d548d3a89610596e6d28c769459ebd3588297522e"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_linux_amd64.tar.gz"
      sha256 "11e980390752171f59aea85b4ea6a0059daa578d8c787df56e99346d82e41bc9"
    end
  end

  def install
    bin.install "reproof"
  end

  test do
    assert_match "elf64", shell_output("#{bin}/reproof test")
  end
end

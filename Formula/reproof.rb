class Reproof < Formula
  desc "Zero-dependency binary supply-chain diff and hardening verifier"
  homepage "https://github.com/Uhudsavasindankacanokcu2/reproof"
  version "1.4.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_darwin_arm64.tar.gz"
      sha256 "0a24e456966d479191079b85a1c4857b1e817fd25e884e7fee4b37db444e32cd"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_darwin_amd64.tar.gz"
      sha256 "7d861694cd72548d0ed3773f15214b1eec1804e0d9151ebf9b7416ee55f2865d"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_linux_amd64.tar.gz"
      sha256 "8029acc071d46a5535acc36f5c6702097201652d068a58e8cc07031934a5970a"
    end
  end

  def install
    bin.install "reproof"
  end

  test do
    assert_match "elf64", shell_output("#{bin}/reproof test")
  end
end

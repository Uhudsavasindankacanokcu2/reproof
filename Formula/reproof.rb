class Reproof < Formula
  desc "Zero-dependency binary supply-chain diff and hardening verifier"
  homepage "https://github.com/Uhudsavasindankacanokcu2/reproof"
  version "1.2.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_darwin_arm64.tar.gz"
      sha256 "06939e5a82b3828453a0092d791f3175f7c4b6747722ba12898ea12f9feb444c"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_darwin_amd64.tar.gz"
      sha256 "e700635620ff41b3d5e2e6283aef28bc8fab939c7e355ebb24941059e629e9e2"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_linux_amd64.tar.gz"
      sha256 "208a747fe143d1d58d86d107616b07e65f16d196018b5084241fea099648bc94"
    end
  end

  def install
    bin.install "reproof"
  end

  test do
    assert_match "elf64", shell_output("#{bin}/reproof test")
  end
end

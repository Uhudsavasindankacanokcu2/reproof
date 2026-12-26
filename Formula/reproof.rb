class Reproof < Formula
  desc "Zero-dependency binary supply-chain diff and hardening verifier"
  homepage "https://github.com/Uhudsavasindankacanokcu2/reproof"
  version "1.1.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_darwin_arm64.tar.gz"
      sha256 "b9da3a307e8fe30ffdbc5158d5f18b337fa332b46a19713f107b1d724751400f"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_darwin_amd64.tar.gz"
      sha256 "c7b00f6bbfb75cb4b4aec2114a183bb2a139a04764186817128655768abcf6b3"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_linux_amd64.tar.gz"
      sha256 "823f85dca3ad7ef1c783958ee5eabc8f21cdebd99cd06a7db90335b213acc739"
    end
  end

  def install
    bin.install "reproof"
  end

  test do
    assert_match "elf64", shell_output("#{bin}/reproof test")
  end
end

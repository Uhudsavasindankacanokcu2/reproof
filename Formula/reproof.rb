class Reproof < Formula
  desc "Zero-dependency binary supply-chain diff and hardening verifier"
  homepage "https://github.com/Uhudsavasindankacanokcu2/reproof"
  version "1.6.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_darwin_arm64.tar.gz"
      sha256 "2d1735876276702bd113477fc42636599426b587253232379aad0f7b676c08d4"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_darwin_amd64.tar.gz"
      sha256 "e638c8b52413a2f4dfda81ef7bbc9a8a6a0d2d5199fa38a00fae2f1c982e14ee"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/reproof/releases/download/v#{version}/reproof_#{version}_linux_amd64.tar.gz"
      sha256 "5ed42e1d41b672858a597a521ea467788130adea07d7cff7d4699a852ab5dd96"
    end
  end

  def install
    bin.install "reproof"
  end

  test do
    assert_match "elf64", shell_output("#{bin}/reproof test")
  end
end

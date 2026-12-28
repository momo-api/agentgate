class Agentgate < Formula
  desc "Local-first Rust security gatekeeper for AI coding agents and MCP servers"
  homepage "https://github.com/momo-api/agentgate"
  version "0.3.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/momo-api/agentgate/releases/download/v#{version}/agentgate-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "aa88a6435cf9d6ba19e576ad38ea97b4eb585cf44ae96d0ba993688e7f45819e"
    else
      url "https://github.com/momo-api/agentgate/releases/download/v#{version}/agentgate-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "3643a710c7522618e1ae17d57dfd3a998f3e89ad98251779c4e42371890beac3"
    end
  end

  on_linux do
    url "https://github.com/momo-api/agentgate/releases/download/v#{version}/agentgate-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "380ad4fc81aeb1cc3bd76eec6e6c8e1949ef65730520f08f0afee8efe7338e8a"
  end

  def install
    bin.install "agentgate"
    pkgshare.install "rules" if Dir.exist?("rules")
  end

  def caveats
    <<~EOS
      Quick start:
        agentgate audit --save-baseline
        agentgate protect --status
        agentgate daemon install
    EOS
  end

  test do
    assert_match "agentgate", shell_output("#{bin}/agentgate --version")
  end
end

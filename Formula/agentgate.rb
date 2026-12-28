class Agentgate < Formula
  desc "AI-era Huorong-style local security gatekeeper (eBPF LSM, YARA-X, Quarantine, MCP Proxy, Sandbox)"
  homepage "https://github.com/momo-api/agentgate"
  version "1.1.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/momo-api/agentgate/releases/download/v#{version}/agentgate-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "93549f2d56ad0dc6a6f0d94fe64806699d45447aeb0c3dade4b3360efe71df36"
    else
      url "https://github.com/momo-api/agentgate/releases/download/v#{version}/agentgate-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "426975a4ad221b447a0090d7f0519b329339e3cd8a92023ccef09b342f189393"
    end
  end

  on_linux do
    url "https://github.com/momo-api/agentgate/releases/download/v#{version}/agentgate-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "6d3acccfb5383c961241648ef2ddb528d2759cdf5dc879f6ca54734188fe243b"
  end

  def install
    bin.install "agentgate"
    pkgshare.install "rules" if Dir.exist?("rules")
    pkgshare.install "bpf" if Dir.exist?("bpf")
    pkgshare.install "scripts" if Dir.exist?("scripts")
  end

  def caveats
    <<~EOS
      Quick start:
        agentgate audit --save-baseline
        agentgate shield --status
        agentgate protect --status
        agentgate daemon install
    EOS
  end

  test do
    assert_match "agentgate", shell_output("#{bin}/agentgate --version")
  end
end

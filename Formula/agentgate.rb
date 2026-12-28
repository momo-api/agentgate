class Agentgate < Formula
  desc "AI-era Huorong-style local security gatekeeper (eBPF LSM, YARA-X, Quarantine, MCP Proxy, Sandbox)"
  homepage "https://github.com/momo-api/agentgate"
  version "1.0.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/momo-api/agentgate/releases/download/v#{version}/agentgate-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_AARCH64_APPLE_DARWIN_SHA256"
    else
      url "https://github.com/momo-api/agentgate/releases/download/v#{version}/agentgate-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_X86_64_APPLE_DARWIN_SHA256"
    end
  end

  on_linux do
    url "https://github.com/momo-api/agentgate/releases/download/v#{version}/agentgate-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "REPLACE_WITH_X86_64_LINUX_SHA256"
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

class Agentgate < Formula
  desc "AI-era Huorong-style local security gatekeeper (eBPF LSM, YARA-X, Quarantine, MCP Proxy, Sandbox)"
  homepage "https://github.com/momo-api/agentgate"
  version "1.1.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/momo-api/agentgate/releases/download/v#{version}/agentgate-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "e4c6773f60ecdf54a8cd4b6233d2efee7f200ce0de4386a558bcba1bf85474da"
    else
      url "https://github.com/momo-api/agentgate/releases/download/v#{version}/agentgate-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "09fe1e9c6db5e948c08a6248f45d04fdfd36d9ee132adad851fbc92f27a8d5c6"
    end
  end

  on_linux do
    url "https://github.com/momo-api/agentgate/releases/download/v#{version}/agentgate-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "8a7967545a251e15edccf0ed6eeb3d6996a86c94683a7788cc646a7381772252"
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

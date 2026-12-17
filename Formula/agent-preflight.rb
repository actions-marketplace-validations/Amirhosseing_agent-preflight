class AgentPreflight < Formula
  desc "Offline security checks for AI coding agents and MCP servers"
  homepage "https://github.com/Amirhosseing/agent-preflight"
  version "1.0.1"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.1/agent-preflight_1.0.1_darwin_arm64"
      sha256 "6718b34b9a12086690c055dcfbfdf3c2c43dcc8a6d2bbc9248161eadca7e5565"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.1/agent-preflight_1.0.1_darwin_amd64"
      sha256 "34e97f9b3b36fde90989808099b84f74503fb488c107c73daf50a64bd1a09789"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.1/agent-preflight_1.0.1_linux_arm64"
      sha256 "51d018e024049c9fe466c7c53a7108a3c1cdebebd4727c386464c5b5ba5c5892"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.1/agent-preflight_1.0.1_linux_amd64"
      sha256 "1d1053d7082e7d3a243e833c6c98db3a9799bbb745b204d93ac033ff453a36b6"
    end
  end

  def install
    bin.install Dir["agent-preflight_*"].first => "agent-preflight"
  end

  test do
    assert_match "agent-preflight 1.0.1", shell_output("#{bin}/agent-preflight version")
  end
end

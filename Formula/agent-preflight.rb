class AgentPreflight < Formula
  desc "Offline security checks for AI coding agents and MCP servers"
  homepage "https://github.com/Amirhosseing/agent-preflight"
  version "1.0.2"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.2/agent-preflight_1.0.2_darwin_arm64"
      sha256 "ef31428d68429193669610dc345c7e0bffc6f04d964f30865293d44c68062ab6"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.2/agent-preflight_1.0.2_darwin_amd64"
      sha256 "123ece52cfbc8a8cde0a74144c1b9cbf9b217b232d8dac34a0912b0518a68b8a"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.2/agent-preflight_1.0.2_linux_arm64"
      sha256 "b6f7861fd10e37e7c2744cd203106edb22c76c3be36d9636f4f8ce20319f7873"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v1.0.2/agent-preflight_1.0.2_linux_amd64"
      sha256 "9806f4cbf618fad51b76a8d49ac381b5a3f8470343f29493a6b76a0aa0495fe3"
    end
  end

  def install
    bin.install Dir["agent-preflight_*"].first => "agent-preflight"
  end

  test do
    assert_match "agent-preflight 1.0.2", shell_output("#{bin}/agent-preflight version")
  end
end

class SmartmcpBridge < Formula
  desc "Zero-trust MCP stdio bridge, Desktop CLI, and ChronoGraph Vault sync"
  homepage "https://smartmcp.app"
  license "Apache-2.0"

  # Tagged stable release blocks (`on_macos` with `on_arm`/`on_intel` and
  # `on_linux` with `on_intel`, pointing at verified prebuilt release tarballs
  # from https://github.com/TateStudio/smartmcp.app/releases) are populated automatically
  # on v* release publications with verified SHA-256 checksums.
  #
  # For immediate 1-command installation on macOS/Linux with fail-closed SHA-256
  # and Cosign verification:
  #   curl -fsSL https://smartmcp.app/install.sh | sh

  def install
    bin.install "smartmcp-bridge"
    generate_completions_from_executable(bin/"smartmcp-bridge", "completions")
  end

  test do
    assert_match "SmartMCP Bridge", shell_output("#{bin}/smartmcp-bridge completions bash")
    zsh_out = shell_output("#{bin}/smartmcp-bridge completions zsh")
    assert_match "#compdef smartmcp-bridge", zsh_out
    assert_match "_smartmcp-bridge", zsh_out
    assert_match "connect-oauth", zsh_out
    assert_match "scan", zsh_out
    assert_match "proxy", zsh_out
    assert_match "smartmcp-bridge", shell_output("#{bin}/smartmcp-bridge completions fish")
    assert_match "smartmcp-bridge", shell_output("#{bin}/smartmcp-bridge manifest --json")
  end
end

{
  description = "Agent Preflight: offline security preflight for AI agents and MCP servers";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        version = "1.0.0";
      in
      {
        packages.default = pkgs.buildGoModule {
          pname = "agent-preflight";
          inherit version;
          src = ./.;
          vendorHash = null;
          subPackages = [ "cmd/agent-preflight" ];
          ldflags = [ "-s" "-w" "-X main.version=${version}" ];
          meta = with pkgs.lib; {
            description = "Offline security preflight for AI agent and MCP configuration";
            homepage = "https://github.com/Amirhosseing/agent-preflight";
            license = licenses.mit;
            mainProgram = "agent-preflight";
            platforms = platforms.unix ++ platforms.windows;
          };
        };

        devShells.default = pkgs.mkShell {
          packages = with pkgs; [ go gopls gotools go-tools python3 ];
        };

        checks.default = self.packages.${system}.default;
      });
}

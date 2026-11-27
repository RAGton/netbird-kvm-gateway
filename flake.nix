{
  description = "NetBird KVM SOCKS5 Gateway & Network Scanner";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};

        netbird-ips = pkgs.writeShellApplication {
          name = "netbird-ips";
          runtimeInputs = [ pkgs.openssh pkgs.python3 pkgs.libvirt ];
          text = builtins.readFile ./bin/netbird-ips;
        };

        vpn-tunnel = pkgs.writeShellApplication {
          name = "vpn-tunnel";
          runtimeInputs = [ pkgs.libvirt pkgs.openssh pkgs.systemd pkgs.gawk pkgs.coreutils ];
          text = builtins.readFile ./bin/vpn-tunnel;
        };
      in {
        packages = {
          default = pkgs.symlinkJoin {
            name = "netbird-kvm-gateway";
            paths = [ netbird-ips vpn-tunnel ];
          };
          inherit netbird-ips vpn-tunnel;
        };

        apps = {
          default = flake-utils.lib.mkApp { drv = vpn-tunnel; };
          vpn-tunnel = flake-utils.lib.mkApp { drv = vpn-tunnel; };
          netbird-ips = flake-utils.lib.mkApp { drv = netbird-ips; };
        };

        devShells.default = pkgs.mkShell {
          packages = [
            pkgs.python3
            pkgs.libvirt
            pkgs.openssh
            pkgs.git
            pkgs.gh
          ];
        };
      }
    ) // {
      # Módulo NixOS do sistema
      nixosModules.default = import ./nix/module.nix;
      nixosModules.netbird-kvm-gateway = import ./nix/module.nix;

      # Módulo Home Manager
      homeManagerModules.default = { config, lib, pkgs, ... }: {
        imports = [ ./nix/module.nix ];
        services.netbird-kvm-gateway.isHomeManager = true;
      };
      homeManagerModules.netbird-kvm-gateway = self.homeManagerModules.default;
    };
}

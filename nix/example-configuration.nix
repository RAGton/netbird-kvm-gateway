# Exemplo de uso no /etc/nixos/configuration.nix ou flake
{ config, pkgs, ... }:

{
  imports = [
    # Importe o módulo do repositório
    ./nix/module.nix
  ];

  # Configuração declarativa do NetBird KVM Gateway
  services.netbird-kvm-gateway = {
    enable = true;
    user = "ragton";

    # Parâmetros da Máquina Virtual
    vmName = "win11";
    vmHost = "192.168.122.215";
    vmUser = "aguia"; # ou o usuário configurado na VM
    vmSshPort = 22;
    sshKey = "/home/ragton/.ssh/id_ed25519";

    # Configuração do Proxy SOCKS5
    socksHost = "127.0.0.1";
    socksPort = 1080;

    # Opcional: remover sufixo corporativo na listagem do netbird-ips
    domainSuffix = ".exemplo.local";
  };
}

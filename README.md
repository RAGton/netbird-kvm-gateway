# NetBird KVM Gateway

Compartilhamento de VPN NetBird ativa em VM Windows (KVM / QEMU / libvirt) com o Host Linux via túnel SOCKS5 dinâmico (`ssh -D`) e scanner de rede integrado.

## Arquitetura

```
+-------------------------------------------------------+
| Host Linux                                            |
|                                                       |
|  [ Navegadores / CLI ]                                |
|         │                                             |
|         ▼ (SOCKS5 - 127.0.0.1:1080)                   |
|  [ netbird-proxy.service ]                            |
|         │                                             |
|         ▼ (Túnel SSH Dinâmico via libvirt nat/bridge) |
+─────────┼─────────────────────────────────────────────+
          │
          ▼
+───────────────────────────────────────────────────────+
| Guest VM Windows 11 (KVM)                             |
|                                                       |
|  [ OpenSSH Server (sshd) ]                            |
|         │                                             |
|  [ NetBird Client Service (WireGuard Interface) ]     |
+─────────┼─────────────────────────────────────────────+
          │
          ▼
+───────────────────────────────────────────────────────+
| Rede NetBird (Peers / Gateways / Recursos Privados)   |
+───────────────────────────────────────────────────────+
```

## Funcionalidades

- **Túnel SOCKS5 sob demanda**: Roteamento transparente do host para os recursos da VPN sem poluir a tabela de rotas local do Linux.
- **Gerenciador de Ciclo de Vida (`vpn-tunnel`)**: Inicia a VM KVM se desligada, aguarda o SSH responder e conecta o proxy. Permite `start`, `stop`, `restart` e `status`.
- **Consulta e Scanner Integrado (`netbird-ips`)**: Extrai peers e redes via CLI remota do NetBird e escaneia portas comuns diretamente através do túnel SOCKS5 local.

## Estrutura do Projeto

```
netbird-kvm-gateway/
├── bin/
│   ├── netbird-ips          # Script Python/Bash de listagem e scan
│   └── vpn-tunnel           # Controle da VM virsh e systemd unit
├── systemd/
│   └── netbird-proxy.service # Unit systemd user do túnel SSH
├── config.env.example       # Template de configuração
├── install.sh               # Script de instalação local
└── README.md
```

## Pré-requisitos

1. **Host Linux**:
   - `libvirt` / `virsh`
   - `openssh-client`
   - `python3`
   - `systemd` (user session)

2. **Guest Windows 11**:
   - Cliente oficial do NetBird instalado e autenticado.
   - Recurso OpenSSH Server ativo:
     ```powershell
     # Executar como Administrador no PowerShell do Windows
     Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
     Start-Service sshd
     Set-Service -Name sshd -StartupType 'Automatic'
     New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22
     ```
   - Chave pública SSH do host adicionada em `C:\Users\<Usuario>\.ssh\authorized_keys` (ou `C:\ProgramData\ssh\administrators_authorized_keys` se administrador).

## Instalação

Clone o repositório e execute o instalador:

```bash
git clone https://github.com/RAGton/netbird-kvm-gateway.git
cd netbird-kvm-gateway
./install.sh
```

Edite as variáveis em `~/.config/netbird-kvm-gateway/config.env`:

```bash
VM_NAME="win11"
VM_HOST="192.168.122.215"
VM_USER="seu_usuario"
SOCKS_PORT="1080"
```

## Uso

### 1. Iniciar ou parar o túnel

```bash
# Inicia VM (se necessário) e ativa o proxy SOCKS5
vpn-tunnel start

# Verifica o estado da VM e da unit systemd
vpn-tunnel status

# Encerra o túnel e desliga a VM
vpn-tunnel stop
```

### 2. Listar peers e recursos NetBird

```bash
# Listar todos os peers
netbird-ips

# Filtrar por termo
netbird-ips servidor-web

# Filtrar e escanear portas abertas via SOCKS5
netbird-ips servidor-web --scan

# Escanear um IP específico
netbird-ips --scan 10.10.10.50
```

## Configuração nos Navegadores

Configure o proxy SOCKS5 manual para direcionar requisições ao túnel:
- **Tipo de Proxy**: SOCKS v5
- **Host do Proxy**: `127.0.0.1`
- **Porta**: `1080`
- **Proxy DNS ao usar SOCKS v5**: Ativado (recomendado para resolução remota de nomes)

Em navegadores como Zen Browser, Firefox ou Chromium (via extensões como FoxyProxy ou SwitchyOmega), você pode configurar regras automáticas para encaminhar apenas os domínios ou IPs pertencentes à VPN.

## Uso no NixOS / Flakes

O repositório é um **Flake Nix completo**, contendo os pacotes, apps, devShell e módulos prontos para o NixOS e Home Manager.

### 1. Testar ou rodar diretamente via Flake

```bash
# Executa o scanner diretamente via nix run (sem instalar nada)
nix run github:RAGton/netbird-kvm-gateway#netbird-ips -- --help

# Ou localmente dentro do repositório
nix run .#vpn-tunnel -- status
```

### 2. Integrar no seu `flake.nix` do sistema

Adicione o repositório como input:

```nix
{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    netbird-kvm-gateway.url = "github:RAGton/netbird-kvm-gateway";
  };

  outputs = { self, nixpkgs, netbird-kvm-gateway, ... }: {
    nixosConfigurations.seu-host = nixpkgs.lib.nixosSystem {
      modules = [
        netbird-kvm-gateway.nixosModules.default
        {
          services.netbird-kvm-gateway = {
            enable = true;
            user = "seu_usuario";
            vmName = "win11";
            vmUser = "usuario_windows";
            sshKey = "/home/seu_usuario/.ssh/id_ed25519";
            # Se omitir vmHost, ele descobre o IP via libvirt virsh domifaddr automaticamente
            socksPort = 1080;
          };
        }
      ];
    };
  };
}
```

### 3. Uso tradicional (sem Flakes)

No seu `/etc/nixos/configuration.nix`:

```nix
imports = [
  /caminho/para/netbird-kvm-gateway/nix/module.nix
];

services.netbird-kvm-gateway = {
  enable = true;
  user = "ragton";
  vmName = "win11";
  vmUser = "aguia";
  sshKey = "/home/ragton/.ssh/id_ed25519";
  socksPort = 1080;
};
```

## Licença

MIT

# Módulo NixOS / Home Manager para o NetBird KVM Gateway
{ config, lib, pkgs, ... }:

with lib;

let
  cfg = config.services.netbird-kvm-gateway;

  # Script Python / Scanner de IPs empacotado no Nix
  netbirdIpsScript = pkgs.writeShellApplication {
    name = "netbird-ips";
    runtimeInputs = [ pkgs.openssh pkgs.python3 ];
    text = ''
      export VM_HOST="''${VM_HOST:-${cfg.vmHost}}"
      export VM_USER="''${VM_USER:-${cfg.vmUser}}"
      export VM_SSH_PORT="''${VM_SSH_PORT:-${toString cfg.vmSshPort}}"
      export SSH_KEY="''${SSH_KEY:-${if cfg.sshKey != null then cfg.sshKey else ""}}"
      export SOCKS_HOST="''${SOCKS_HOST:-${cfg.socksHost}}"
      export SOCKS_PORT="''${SOCKS_PORT:-${toString cfg.socksPort}}"
      export DOMAIN_SUFFIX="''${DOMAIN_SUFFIX:-${cfg.domainSuffix}}"
      export NETBIRD_EXE_PATH="''${NETBIRD_EXE_PATH:-${cfg.netbirdExePath}}"

      python3 - "$@" << 'PYEOF'
import sys, os, subprocess, re, socket, concurrent.futures

vm_host = os.environ.get("VM_HOST")
vm_user = os.environ.get("VM_USER")
vm_ssh_port = os.environ.get("VM_SSH_PORT")
ssh_key = os.environ.get("SSH_KEY")
socks_host = os.environ.get("SOCKS_HOST")
socks_port = int(os.environ.get("SOCKS_PORT", "1080"))
domain_suffix = os.environ.get("DOMAIN_SUFFIX", "")
netbird_exe = os.environ.get("NETBIRD_EXE_PATH", r"C:\Program Files\Netbird\netbird.exe")

args = sys.argv[1:]
do_scan = False
scan_target = None
filter_terms = []

i = 0
while i < len(args):
    arg = args[i]
    if arg in ("--scan", "-s"):
        do_scan = True
        if i + 1 < len(args) and not args[i+1].startswith("-"):
            scan_target = args[i+1].strip()
            i += 1
    elif arg in ("--help", "-h"):
        print("Uso: netbird-ips [termo] [--scan [IP]]")
        sys.exit(0)
    else:
        filter_terms.append(arg.strip())
    i += 1

filter_term = " ".join(filter_terms).lower() if filter_terms else None
if not filter_term and scan_target:
    filter_term = scan_target.lower()

ssh_cmd = ["ssh", "-p", vm_ssh_port, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new"]
if ssh_key:
    ssh_cmd.extend(["-i", ssh_key])
ssh_cmd.extend([f"{vm_user}@{vm_host}", f'"{netbird_exe}" status -d'])

res = subprocess.run(ssh_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
if not res.stdout:
    print(f"Erro: Nao foi possivel obter o status do NetBird ({vm_user}@{vm_host}).")
    sys.exit(1)

blocks = res.stdout.split("\n\n")
rows = []
all_ips_to_scan = set()

local_ip_m = re.search(r"NetBird IP:\s*([0-9\.]+)", blocks[0]) if blocks else None
local_netbird_ip = local_ip_m.group(1) if local_ip_m else None

for b in blocks:
    if "NetBird IP:" not in b:
        continue
    peer_m = re.search(r"^\s*([a-zA-Z0-9_\-\.]+):", b, re.MULTILINE)
    ip_m = re.search(r"NetBird IP:\s*([0-9\.]+)", b)
    net_m = re.search(r"Networks:\s*([^\n]+)", b)

    peer = peer_m.group(1) if peer_m else "-"
    if domain_suffix and peer.endswith(domain_suffix):
        peer = peer[:-len(domain_suffix)]

    ip = ip_m.group(1) if ip_m else "-"
    networks = net_m.group(1) if net_m else "-"

    if peer == "-" and local_netbird_ip and ip == local_netbird_ip:
        peer = "gateway-vm (local)"

    full_line = f"{peer} {ip} {networks}".lower()
    if filter_term and filter_term not in full_line:
        continue

    rows.append((peer, ip, networks))

    if do_scan:
        if ip and ip != "-":
            all_ips_to_scan.add(ip)
        if networks and networks != "-":
            for n in networks.split(","):
                n = n.strip()
                if "/32" in n:
                    all_ips_to_scan.add(n.replace("/32", ""))

print("=" * 82)
print(f" {'PEER / GATEWAY':<33} {'NETBIRD IP':<18} {'RECURSOS / REDES'}")
print("-" * 82)
for p, ip, nets in rows:
    print(f" {p:<33} {ip:<18} {nets}")
print("=" * 82)
print(f" Total listado: {len(rows)} itens")

if not do_scan or not all_ips_to_scan:
    if not do_scan and len(rows) > 0:
        print("\nDica: use '--scan' no final para verificar as portas abertas!")
    sys.exit(0)

COMMON_PORTS = [22, 80, 443, 8443, 10443, 44043, 4443, 8080, 3389]
SERVICE_HINTS = {
    22: "SSH", 80: "HTTP", 443: "HTTPS", 3389: "RDP",
    44043: "Admin Portal", 8443: "HTTPS Alt", 10443: "SSL-VPN", 4443: "HTTPS Sec", 8080: "HTTP Alt"
}

def check_socks5(target_ip, target_port, proxy_host=socks_host, proxy_port=socks_port, timeout=1.5):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((proxy_host, proxy_port))
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            s.close()
            return None
        ip_bytes = socket.inet_aton(target_ip)
        port_bytes = target_port.to_bytes(2, "big")
        s.sendall(b"\x05\x01\x00\x01" + ip_bytes + port_bytes)
        reply = s.recv(10)
        s.close()
        if len(reply) >= 4 and reply[1] == 0x00:
            return target_port
    except Exception:
        pass
    return None

def scan_single_ip(target):
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=9) as executor:
        futures = {executor.submit(check_socks5, target, port): port for port in COMMON_PORTS}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                open_ports.append(res)
    open_ports.sort()
    return target, open_ports

print("\n" + "=" * 82)
print(f" ESCANEANDO PORTAS (SOCKS5 {socks_host}:{socks_port})...")
print("=" * 82)

with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
    results = executor.map(scan_single_ip, sorted(list(all_ips_to_scan)))
    for target, open_ports in results:
        if open_ports:
            ports_str = ", ".join([f"{p} ({SERVICE_HINTS.get(p, 'tcp')})" for p in open_ports])
            print(f" [\033[32m✓\033[0m] {target:<18} -> \033[32m{ports_str}\033[0m")
        else:
            print(f" [x] {target:<18} -> fechado / sem resposta")
print("=" * 82)
PYEOF
    '';
  };

  # Script de controle da VM e do serviço
  vpnTunnelScript = pkgs.writeShellApplication {
    name = "vpn-tunnel";
    runtimeInputs = [ pkgs.libvirt pkgs.openssh pkgs.systemd ];
    text = ''
      ACTION="''${1:-status}"
      VM_NAME="${cfg.vmName}"
      VM_HOST="${cfg.vmHost}"
      VM_USER="${cfg.vmUser}"
      VM_SSH_PORT="${toString cfg.vmSshPort}"
      LIBVIRT_URI="${cfg.libvirtUri}"
      SOCKS_HOST="${cfg.socksHost}"
      SOCKS_PORT="${toString cfg.socksPort}"
      SERVICE_NAME="${if cfg.isHomeManager then "netbird-proxy.service" else "netbird-proxy-${cfg.user}.service"}"
      SYSTEMCTL_CMD="${if cfg.isHomeManager then "systemctl --user" else "systemctl"}"

      SSH_ARGS=(-p "$VM_SSH_PORT" -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=accept-new)
      ${optionalString (cfg.sshKey != null) ''
        SSH_ARGS+=(-i "${cfg.sshKey}")
      ''}

      case "$ACTION" in
        start)
          if ! virsh -c "$LIBVIRT_URI" list --name | grep -q "^''${VM_NAME}\$"; then
            echo "Iniciando VM $VM_NAME..."
            virsh -c "$LIBVIRT_URI" start "$VM_NAME"
            echo "Aguardando Windows e OpenSSH..."
            until ssh "''${SSH_ARGS[@]}" "''${VM_USER}@''${VM_HOST}" "echo ok" >/dev/null 2>&1; do
              sleep 2
            done
          fi
          echo "Iniciando servico do proxy..."
          $SYSTEMCTL_CMD restart "$SERVICE_NAME"
          echo "Pronto! Proxy ativo em ''${SOCKS_HOST}:''${SOCKS_PORT}."
          ;;
        stop)
          echo "Parando proxy..."
          $SYSTEMCTL_CMD stop "$SERVICE_NAME"
          echo "Desligando VM $VM_NAME..."
          virsh -c "$LIBVIRT_URI" shutdown "$VM_NAME"
          ;;
        restart)
          $SYSTEMCTL_CMD restart "$SERVICE_NAME"
          ;;
        status)
          echo "=== Estado da VM ($VM_NAME) ==="
          virsh -c "$LIBVIRT_URI" domstate "$VM_NAME" 2>&1
          echo ""
          echo "=== Status do Servico ==="
          $SYSTEMCTL_CMD status "$SERVICE_NAME" --no-pager
          ;;
        *)
          echo "Uso: vpn-tunnel {start|stop|restart|status}"
          exit 1
          ;;
      esac
    '';
  };

  sshCmd = pkgs.writeShellScript "netbird-proxy-ssh" ''
    exec ${pkgs.openssh}/bin/ssh -N \
      -D "${cfg.socksHost}:${toString cfg.socksPort}" \
      -p "${toString cfg.vmSshPort}" \
      -o ServerAliveInterval=15 \
      -o ServerAliveCountMax=3 \
      -o ExitOnForwardFailure=yes \
      -o StrictHostKeyChecking=accept-new \
      ${optionalString (cfg.sshKey != null) "-i \"${cfg.sshKey}\""} \
      "${cfg.vmUser}@${cfg.vmHost}"
  '';

in {
  options.services.netbird-kvm-gateway = {
    enable = mkEnableOption "Túnel SOCKS5 dinâmico e utilitários para NetBird via VM Windows KVM";

    isHomeManager = mkOption {
      type = types.bool;
      default = false;
      description = "Define se este módulo está sendo executado como módulo Home Manager (user service).";
    };

    user = mkOption {
      type = types.str;
      default = "ragton";
      description = "Usuário do host Linux sob o qual o serviço SSH será executado.";
    };

    vmName = mkOption {
      type = types.str;
      default = "win11";
      description = "Nome do domínio da VM no libvirt/virsh.";
    };

    vmHost = mkOption {
      type = types.str;
      default = "192.168.122.215";
      description = "Endereço IP da VM Windows na rede virtual libvirt.";
    };

    vmUser = mkOption {
      type = types.str;
      default = "user";
      description = "Usuário Windows com OpenSSH habilitado.";
    };

    vmSshPort = mkOption {
      type = types.port;
      default = 22;
      description = "Porta do OpenSSH na VM Windows.";
    };

    sshKey = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Caminho absoluto para a chave privada SSH do host.";
    };

    socksHost = mkOption {
      type = types.str;
      default = "127.0.0.1";
      description = "Endereço de bind local para o SOCKS5.";
    };

    socksPort = mkOption {
      type = types.port;
      default = 1080;
      description = "Porta local para o proxy SOCKS5.";
    };

    domainSuffix = mkOption {
      type = types.str;
      default = "";
      description = "Sufixo de domínio para truncar na visualização do netbird-ips.";
    };

    netbirdExePath = mkOption {
      type = types.str;
      default = "C:\\Program Files\\Netbird\\netbird.exe";
      description = "Caminho do netbird.exe no Windows.";
    };

    libvirtUri = mkOption {
      type = types.str;
      default = "qemu:///system";
      description = "URI de conexão da libvirt.";
    };
  };

  config = mkIf cfg.enable {
    # Disponibiliza os comandos no ambiente do sistema ou usuário
    environment.systemPackages = mkIf (!cfg.isHomeManager) [
      netbirdIpsScript
      vpnTunnelScript
    ];

    # Se usado via Home Manager
    home.packages = mkIf (cfg.isHomeManager && (options ? home.packages)) [
      netbirdIpsScript
      vpnTunnelScript
    ];

    # Serviço systemd (NixOS System Service com User)
    systemd.services."netbird-proxy-${cfg.user}" = mkIf (!cfg.isHomeManager) {
      description = "NetBird VPN SOCKS5 Tunnel via VM Windows Gateway";
      after = [ "network.target" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        Type = "simple";
        User = cfg.user;
        ExecStart = "${sshCmd}";
        Restart = "always";
        RestartSec = 5;
      };
    };

    # Serviço systemd (Home Manager User Service)
    systemd.user.services."netbird-proxy" = mkIf cfg.isHomeManager {
      Unit = {
        Description = "NetBird VPN SOCKS5 Tunnel via VM Windows Gateway";
        After = [ "network.target" ];
      };

      Service = {
        Type = "simple";
        ExecStart = "${sshCmd}";
        Restart = "always";
        RestartSec = 5;
      };

      Install = {
        WantedBy = [ "default.target" ];
      };
    };
  };
}

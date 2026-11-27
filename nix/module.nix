# Módulo NixOS / Home Manager para o NetBird KVM Gateway
{ config, lib, pkgs, ... }:

with lib;

let
  cfg = config.services.netbird-kvm-gateway;

  # Script Python / Scanner de IPs empacotado no Nix
  netbirdIpsScript = pkgs.writeShellApplication {
    name = "netbird-ips";
    runtimeInputs = [ pkgs.openssh pkgs.python3 pkgs.libvirt ];
    text = ''
      export VM_NAME="''${VM_NAME:-${cfg.vmName}}"
      export LIBVIRT_URI="''${LIBVIRT_URI:-${cfg.libvirtUri}}"

      if [ -z "''${VM_HOST:-}" ]; then
        ${if cfg.vmHost != null && cfg.vmHost != "" then ''
          export VM_HOST="${cfg.vmHost}"
        '' else ''
          DETECTED_IP=$(virsh -c "$LIBVIRT_URI" domifaddr "$VM_NAME" 2>/dev/null | awk '/ipv4/ {print $4}' | cut -d/ -f1 | head -n1 || true)
          export VM_HOST="''${DETECTED_IP:-192.168.122.215}"
        ''}
      fi

      export VM_USER="''${VM_USER:-${cfg.vmUser}}"
      export VM_SSH_PORT="''${VM_SSH_PORT:-${toString cfg.vmSshPort}}"
      export SSH_KEY="''${SSH_KEY:-${if cfg.sshKey != null then cfg.sshKey else ""}}"
      export SOCKS_HOST="''${SOCKS_HOST:-${cfg.socksHost}}"
      export SOCKS_PORT="''${SOCKS_PORT:-${toString cfg.socksPort}}"
      export DOMAIN_SUFFIX="''${DOMAIN_SUFFIX:-${cfg.domainSuffix}}"
      export NETBIRD_EXE_PATH="''${NETBIRD_EXE_PATH:-${cfg.netbirdExePath}}"

      python3 - "$@" << 'PYEOF'
import sys, os, subprocess, re, socket, json, time, ipaddress, concurrent.futures

vm_host = os.environ.get("VM_HOST", "192.168.122.215")
vm_user = os.environ.get("VM_USER", "user")
vm_ssh_port = os.environ.get("VM_SSH_PORT", "22")
ssh_key = os.environ.get("SSH_KEY", "")
socks_host = os.environ.get("SOCKS_HOST", "127.0.0.1")
socks_port = int(os.environ.get("SOCKS_PORT", "1080"))
domain_suffix = os.environ.get("DOMAIN_SUFFIX", "")
netbird_exe = os.environ.get("NETBIRD_EXE_PATH", r"C:\Program Files\Netbird\netbird.exe")

CACHE_FILE = f"/tmp/netbird-status-{os.getuid()}.cache"
CACHE_TTL = 45

args = sys.argv[1:]
do_scan = False
scan_target = None
output_json = False
force_refresh = False
filter_terms = []

i = 0
while i < len(args):
    arg = args[i]
    if arg in ("--scan", "-s"):
        do_scan = True
        if i + 1 < len(args) and not args[i+1].startswith("-"):
            scan_target = args[i+1].strip()
            i += 1
    elif arg in ("--json", "-j"):
        output_json = True
    elif arg in ("--refresh", "-r"):
        force_refresh = True
    elif arg in ("--help", "-h"):
        print("Uso: netbird-ips [termo] [--scan [IP|Host]] [--json] [--refresh]")
        sys.exit(0)
    else:
        filter_terms.append(arg.strip())
    i += 1

filter_term = " ".join(filter_terms).lower() if filter_terms else None
if not filter_term and scan_target:
    filter_term = scan_target.lower()

raw_output = None
if not force_refresh and os.path.exists(CACHE_FILE):
    try:
        mtime = os.path.getmtime(CACHE_FILE)
        if (time.time() - mtime) < CACHE_TTL:
            with open(CACHE_FILE, "r", encoding="utf-8") as f:
                raw_output = f.read()
    except Exception:
        pass

if not raw_output:
    ssh_cmd = ["ssh", "-p", vm_ssh_port, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new"]
    if ssh_key:
        ssh_cmd.extend(["-i", ssh_key])
    ssh_cmd.extend([f"{vm_user}@{vm_host}", f'"{netbird_exe}" status -d'])

    res = subprocess.run(ssh_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    if res.stdout:
        raw_output = res.stdout
        try:
            with open(CACHE_FILE, "w", encoding="utf-8") as f:
                f.write(raw_output)
        except Exception:
            pass

if not raw_output:
    if output_json:
        print(json.dumps({"error": f"Nao foi possivel obter status ({vm_user}@{vm_host})"}))
    else:
        print(f"Erro: Nao foi possivel obter o status do NetBird ({vm_user}@{vm_host}).")
    sys.exit(1)

blocks = raw_output.split("\n\n")
entries = []
all_targets_to_scan = set()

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
    networks_raw = net_m.group(1).strip() if net_m else "-"
    network_list = [n.strip() for n in networks_raw.split(",")] if networks_raw != "-" else []

    if peer == "-" and local_netbird_ip and ip == local_netbird_ip:
        peer = "gateway-vm (local)"

    full_line = f"{peer} {ip} {networks_raw}".lower()
    if filter_term and filter_term not in full_line:
        continue

    entries.append({"peer": peer, "ip": ip, "networks": network_list})

    if do_scan:
        if ip and ip != "-":
            all_targets_to_scan.add(ip)
        for net in network_list:
            if "/" in net:
                try:
                    ip_net = ipaddress.ip_network(net, strict=False)
                    if ip_net.num_addresses == 1:
                        all_targets_to_scan.add(str(ip_net.network_address))
                    elif ip_net.num_addresses <= 256:
                        count = 0
                        for host in ip_net.hosts():
                            all_targets_to_scan.add(str(host))
                            count += 1
                            if count >= 30:
                                break
                    else:
                        all_targets_to_scan.add(str(ip_net.network_address + 1))
                except ValueError:
                    all_targets_to_scan.add(net)
            else:
                all_targets_to_scan.add(net)

if scan_target:
    all_targets_to_scan.add(scan_target)

COMMON_PORTS = [22, 80, 443, 8443, 10443, 44043, 4443, 8080, 3389]
SERVICE_HINTS = {
    22: "SSH", 80: "HTTP", 443: "HTTPS", 3389: "RDP",
    44043: "Admin Portal", 8443: "HTTPS Alt", 10443: "SSL-VPN", 4443: "HTTPS Sec", 8080: "HTTP Alt"
}

def check_socks5(target, target_port, proxy_host=socks_host, proxy_port=socks_port, timeout=1.5):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((proxy_host, proxy_port))
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            s.close()
            return None
        port_bytes = target_port.to_bytes(2, "big")
        try:
            ip_obj = ipaddress.ip_address(target)
            if ip_obj.version == 4:
                req = b"\x05\x01\x00\x01" + ip_obj.packed + port_bytes
            else:
                s.close()
                return None
        except ValueError:
            domain_bytes = target.encode("utf-8")
            req = b"\x05\x01\x00\x03" + bytes([len(domain_bytes)]) + domain_bytes + port_bytes

        s.sendall(req)
        reply = s.recv(10)
        s.close()
        if len(reply) >= 4 and reply[1] == 0x00:
            return target_port
    except Exception:
        pass
    return None

def scan_single_target(target):
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=9) as executor:
        futures = {executor.submit(check_socks5, target, port): port for port in COMMON_PORTS}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                open_ports.append(res)
    open_ports.sort()
    return target, open_ports

scan_results = {}
if do_scan and all_targets_to_scan:
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        for target, open_ports in executor.map(scan_single_target, sorted(list(all_targets_to_scan))):
            scan_results[target] = open_ports

if output_json:
    print(json.dumps({"gateway_vm": vm_host, "peers": entries, "scan": scan_results if do_scan else None}, indent=2))
    sys.exit(0)

print("=" * 82)
print(f" {'PEER / GATEWAY':<33} {'NETBIRD IP':<18} {'RECURSOS / REDES'}")
print("-" * 82)
for item in entries:
    nets_str = ", ".join(item["networks"]) if item["networks"] else "-"
    print(f" {item['peer']:<33} {item['ip']:<18} {nets_str}")
print("=" * 82)
print(f" Total listado: {len(entries)} itens")

if not do_scan or not all_targets_to_scan:
    if not do_scan and len(entries) > 0:
        print("\nDica: use '--scan' para verificar portas e '--json' para automacao!")
    sys.exit(0)

print("\n" + "=" * 82)
print(f" ESCANEANDO PORTAS (SOCKS5 {socks_host}:{socks_port})...")
print("=" * 82)

for target in sorted(list(scan_results.keys())):
    open_ports = scan_results[target]
    if open_ports:
        ports_str = ", ".join([f"{p} ({SERVICE_HINTS.get(p, 'tcp')})" for p in open_ports])
        print(f" [\033[32m✓\033[0m] {target:<20} -> \033[32m{ports_str}\033[0m")
    else:
        print(f" [x] {target:<20} -> fechado / sem resposta")
print("=" * 82)
PYEOF
    '';
  };

  # Script de controle da VM e do serviço
  vpnTunnelScript = pkgs.writeShellApplication {
    name = "vpn-tunnel";
    runtimeInputs = [ pkgs.libvirt pkgs.openssh pkgs.systemd pkgs.gawk pkgs.coreutils ];
    text = ''
      ACTION="''${1:-status}"
      VM_NAME="${cfg.vmName}"
      VM_USER="${cfg.vmUser}"
      VM_SSH_PORT="${toString cfg.vmSshPort}"
      LIBVIRT_URI="${cfg.libvirtUri}"
      SOCKS_HOST="${cfg.socksHost}"
      SOCKS_PORT="${toString cfg.socksPort}"
      SERVICE_NAME="${if cfg.isHomeManager then "netbird-proxy.service" else "netbird-proxy-${cfg.user}.service"}"
      SYSTEMCTL_CMD="${if cfg.isHomeManager then "systemctl --user" else "systemctl"}"

      resolve_ip() {
        ${if cfg.vmHost != null && cfg.vmHost != "" then ''
          echo "${cfg.vmHost}"
        '' else ''
          local ip
          ip=$(virsh -c "$LIBVIRT_URI" domifaddr "$VM_NAME" 2>/dev/null | awk '/ipv4/ {print $4}' | cut -d/ -f1 | head -n1 || true)
          echo "''${ip:-192.168.122.215}"
        ''}
      }

      VM_HOST=$(resolve_ip)
      SSH_ARGS=(-p "$VM_SSH_PORT" -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=accept-new)
      ${optionalString (cfg.sshKey != null) ''
        SSH_ARGS+=(-i "${cfg.sshKey}")
      ''}

      case "$ACTION" in
        start)
          if ! virsh -c "$LIBVIRT_URI" list --name | grep -q "^''${VM_NAME}\$"; then
            echo "Iniciando VM $VM_NAME..."
            virsh -c "$LIBVIRT_URI" start "$VM_NAME"
            echo "Aguardando atribuicao de rede na VM..."
            for _ in {1..30}; do
              DETECTED=$(virsh -c "$LIBVIRT_URI" domifaddr "$VM_NAME" 2>/dev/null | awk '/ipv4/ {print $4}' | cut -d/ -f1 | head -n1 || true)
              if [ -n "$DETECTED" ]; then
                VM_HOST="$DETECTED"
                break
              fi
              sleep 1
            done
            echo "Aguardando Windows e OpenSSH em $VM_HOST..."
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
          echo "Desligando VM $VM_NAME de forma graciosa..."
          virsh -c "$LIBVIRT_URI" shutdown "$VM_NAME"
          ;;
        restart)
          $SYSTEMCTL_CMD restart "$SERVICE_NAME"
          ;;
        status)
          echo "=== Estado da VM ($VM_NAME) ==="
          virsh -c "$LIBVIRT_URI" domstate "$VM_NAME" 2>&1
          echo "IP detectado: $VM_HOST"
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
    HOST="${if cfg.vmHost != null then cfg.vmHost else ""}"
    if [ -z "$HOST" ]; then
      HOST=$(${pkgs.libvirt}/bin/virsh -c "${cfg.libvirtUri}" domifaddr "${cfg.vmName}" 2>/dev/null | ${pkgs.gawk}/bin/awk '/ipv4/ {print $4}' | cut -d/ -f1 | head -n1 || true)
    fi
    HOST="''${HOST:-192.168.122.215}"

    exec ${pkgs.openssh}/bin/ssh -N \
      -D "${cfg.socksHost}:${toString cfg.socksPort}" \
      -p "${toString cfg.vmSshPort}" \
      -o ServerAliveInterval=15 \
      -o ServerAliveCountMax=3 \
      -o ExitOnForwardFailure=yes \
      -o StrictHostKeyChecking=accept-new \
      ${optionalString (cfg.sshKey != null) "-i \"${cfg.sshKey}\""} \
      "${cfg.vmUser}@$HOST"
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
      type = types.nullOr types.str;
      default = null;
      description = "Endereço IP da VM Windows. Se null, detecta dinamicamente via libvirt.";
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

  config = mkIf cfg.enable (mkMerge [
    (mkIf (!cfg.isHomeManager) {
      environment.systemPackages = [
        netbirdIpsScript
        vpnTunnelScript
      ];

      systemd.services."netbird-proxy-${cfg.user}" = {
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
    })

    (mkIf cfg.isHomeManager (optionalAttrs (options ? home) {
      home.packages = [
        netbirdIpsScript
        vpnTunnelScript
      ];

      systemd.user.services."netbird-proxy" = {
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
    }))
  ]);
}

#!/usr/bin/env bash
set -euo pipefail

# Instalador do NetBird KVM Gateway para o usuario atual
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DEST="${HOME}/.local/bin"
SYSTEMD_DEST="${HOME}/.config/systemd/user"
CONFIG_DEST="${HOME}/.config/netbird-kvm-gateway"

echo "=== Instalador NetBird KVM Gateway ==="

# 1. Cria diretorios necessarios
mkdir -p "$BIN_DEST"
mkdir -p "$SYSTEMD_DEST"
mkdir -p "$CONFIG_DEST"

# 2. Instala binarios
echo "-> Instalando binarios em $BIN_DEST..."
install -m 755 "$BASE_DIR/bin/vpn-tunnel" "$BIN_DEST/vpn-tunnel"
install -m 755 "$BASE_DIR/bin/netbird-ips" "$BIN_DEST/netbird-ips"

# 3. Configura arquivo de ambiente
if [[ ! -f "$CONFIG_DEST/config.env" ]]; then
  echo "-> Criando configuracao inicial em $CONFIG_DEST/config.env..."
  cp "$BASE_DIR/config.env.example" "$CONFIG_DEST/config.env"
  echo "   [!] Edite $CONFIG_DEST/config.env com os dados da sua VM (IP, usuario, etc.)."
else
  echo "-> Arquivo de configuracao existente preservado em $CONFIG_DEST/config.env."
fi

# 4. Instala servico systemd do usuario
echo "-> Instalando unit systemd em $SYSTEMD_DEST..."
install -m 644 "$BASE_DIR/systemd/netbird-proxy.service" "$SYSTEMD_DEST/netbird-proxy.service"

# 5. Recarrega systemd
echo "-> Recarregando daemon do systemd user..."
systemctl --user daemon-reload

echo ""
echo "=== Instalacao concluida com sucesso! ==="
echo "Comandos disponiveis:"
echo "  vpn-tunnel {start|stop|restart|status}"
echo "  netbird-ips [--scan]"
echo ""
echo "Certifique-se de que ~/.local/bin esta no seu PATH."
echo "Para iniciar o tunel agora: vpn-tunnel start"

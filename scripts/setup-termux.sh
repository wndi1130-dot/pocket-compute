#!/data/data/com.termux/files/usr/bin/bash
# Bootstrap a non-root Android Termux environment as a pocket-compute ARM64 worker node.
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

echo "[1/4] Upgrading base packages (prevents libc++ symbol mismatch on fresh Termux installs)..."
yes "" | pkg upgrade -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold"
dpkg --configure -a

echo "[2/4] Installing native ARM64 compute toolchain..."
pkg install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" \
  openssh python python-numpy clang rust ffmpeg nodejs git ripgrep

echo "[3/4] Hardening Termux sshd (port 8022, key-only auth, PermitOpen 127.0.0.1:19421)..."
mkdir -p "$HOME/.ssh" "$HOME/pocket-compute" "$HOME/.termux/boot"
chmod 700 "$HOME/.ssh"
touch "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"

cat > "$PREFIX/etc/ssh/sshd_config" <<'EOF'
Port 8022
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowTcpForwarding local
PermitOpen 127.0.0.1:19421
GatewayPorts no
PrintMotd no
Subsystem sftp /data/data/com.termux/files/usr/libexec/sftp-server
EOF
ssh-keygen -A >/dev/null 2>&1 || true

echo "[4/4] Creating Termux:Boot startup script..."
cat > "$HOME/.termux/boot/start-pcompute.sh" <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash
export PREFIX=/data/data/com.termux/files/usr
export HOME=/data/data/com.termux/files/home
export PATH="$PREFIX/bin:$HOME/bin:$PATH"
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock || true
sshd </dev/null >/dev/null 2>&1 || true
# Keep the Termux:Boot session alive so Android preserves Termux's Foreground Service
# and foreground cpuset (big cores active), and auto-respawns on hot binary upgrades.
while [ -x "$HOME/bin/pcompute" ]; do
  "$HOME/bin/pcompute" daemon --port 19421 --root "$HOME/pocket-compute" \
    --min-ram-mb 2048 --min-disk-mb 5120 --max-concurrent 1 \
    --max-cpu-temp 82 --max-batt-temp 42 \
    >"$HOME/pocket-compute/daemon.log" 2>&1
  sleep 1
done
EOF
chmod 700 "$HOME/.termux/boot/start-pcompute.sh"

echo "Done! Add your controller SSH public key(s) to $HOME/.ssh/authorized_keys, copy the ARM64 pcompute binary to $HOME/bin/pcompute, and run $HOME/.termux/boot/start-pcompute.sh."

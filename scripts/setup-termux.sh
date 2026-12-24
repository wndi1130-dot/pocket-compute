#!/data/data/com.termux/files/usr/bin/bash
# Bootstrap a non-root Android Termux environment as a pocket-compute ARM64 worker node.
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

echo "[1/4] Upgrading base packages (prevents libc++ symbol mismatch on fresh Termux installs)..."
# pkg may exit without reading all of its input; the SIGPIPE that ends `yes` is not a failure.
{ yes "" || true; } | pkg upgrade -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold"
dpkg --configure -a

echo "[2/4] Installing native ARM64 compute toolchain..."
pkg install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" \
  openssh python python-numpy clang rust ffmpeg nodejs git ripgrep

echo "[3/4] Hardening Termux sshd (port 8022, key-only auth, PermitOpen 127.0.0.1:19421)..."
mkdir -p "$HOME/.ssh" "$HOME/bin" "$HOME/pocket-compute" "$HOME/.termux/boot"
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
mkdir -p "$HOME/pocket-compute"
exec 9>"$HOME/pocket-compute/boot.lock"
flock -n 9 || exit 0
# Close flock FD 9 on every spawned child (`9>&-`) so long-lived daemons cannot hold
# the supervisor lock if this wrapper exits unexpectedly.
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock 9>&- || true
sshd 9>&- </dev/null >/dev/null 2>&1 || true
# Keep the Termux:Boot session alive so Android preserves Termux's Foreground Service
# and foreground cpuset (big cores active), and auto-respawns on hot binary upgrades.
# Always restart the daemon with `pkill -x pcompute` (never `pkill -f pcompute`, which
# would also kill this wrapper script and drop Termux's Foreground Service).
LOG="$HOME/pocket-compute/daemon.log"
backoff=1
while true; do
  if [ -x "$HOME/bin/pcompute" ]; then
    [ -s "$LOG" ] && mv -f "$LOG" "$LOG.prev"
    start_ts=$(date +%s)
    "$HOME/bin/pcompute" daemon --port 19421 --root "$HOME/pocket-compute" \
      --min-ram-mb 2048 --min-disk-mb 5120 --max-concurrent 1 \
      --max-cpu-temp 82 --max-batt-temp 42 \
      9>&- >"$LOG" 2>&1
    ran=$(( $(date +%s) - start_ts ))
    if [ "$ran" -ge 5 ]; then
      backoff=1
    else
      [ "$backoff" -lt 30 ] && backoff=$(( backoff * 2 ))
      [ "$backoff" -gt 30 ] && backoff=30
    fi
  fi
  sleep "$backoff"
done
EOF
chmod 700 "$HOME/.termux/boot/start-pcompute.sh"

echo "Done! Add your controller SSH public key(s) to $HOME/.ssh/authorized_keys, copy the ARM64 pcompute binary to $HOME/bin/pcompute, and run $HOME/.termux/boot/start-pcompute.sh."

#!/usr/bin/env bash
# Runs setup-termux.sh against stand-ins for pkg, dpkg and ssh-keygen in a temporary HOME.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir "$tmp/fake"
# Like the real pkg on an up-to-date phone, this one exits without reading its input.
cat > "$tmp/fake/pkg" <<'EOF'
#!/usr/bin/env bash
[ "$1" = upgrade ] && exit "${FAKE_UPGRADE_RC:-0}"
mkdir -p "$PREFIX/etc/ssh"
EOF
printf '#!/usr/bin/env bash\nexit 0\n' | tee "$tmp/fake/dpkg" > "$tmp/fake/ssh-keygen"
chmod +x "$tmp/fake/"*

run() { # <name> <exit code of pkg upgrade>
  mkdir -p "$tmp/$1/home" "$tmp/$1/usr"
  rc=0
  HOME="$tmp/$1/home" PREFIX="$tmp/$1/usr" FAKE_UPGRADE_RC=$2 PATH="$tmp/fake:$PATH" \
    bash "$here/setup-termux.sh" > "$tmp/$1.log" 2>&1 || rc=$?
}
fail() {
  echo "FAIL: $1"
  cat "$2"
  exit 1
}

run fresh 0
log="$tmp/fresh.log"
[ "$rc" = 0 ] || fail "setup exited $rc" "$log"
grep -q '^\[4/4\]' "$log" || fail "setup stopped before step 4" "$log"
[ -d "$tmp/fresh/home/bin" ] || fail "\$HOME/bin is missing" "$log"
[ -x "$tmp/fresh/home/.termux/boot/start-pcompute.sh" ] || fail "boot script is missing" "$log"
grep -q '^PasswordAuthentication no' "$tmp/fresh/usr/etc/ssh/sshd_config" || fail "sshd_config is missing" "$log"

run broken 7
log="$tmp/broken.log"
[ "$rc" != 0 ] || fail "a failed pkg upgrade must stop the setup" "$log"
! grep -q '^\[2/4\]' "$log" || fail "setup went on after a failed pkg upgrade" "$log"

echo "setup-termux.sh: ok"

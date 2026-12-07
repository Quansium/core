#!/usr/bin/env bash
# One-time preparation of the timing computer of decision 0076: Ubuntu Server 26.04 on its own
# partition of the desktop computer. Run it once from the user account, with network access:
#
#   sudo timing/setup.sh
#
# It installs packages from Ubuntu, the pinned Rust toolchain through rustup, Node.js from
# nodejs.org, the crates of the workspaces and the test vectors of the evaluation. It reserves one
# processor core for the measurements and turns off background services. Reboot afterwards.
set -euo pipefail

NODE_VERSION=24.16.0
NODE_SHA256=d804845d34eddc21dc1092b519d643ef40b1f58ec5dec5c22b1f4bd8fabde6c9

if [ "$(id -u)" -ne 0 ] || [ -z "${SUDO_USER:-}" ] || [ "$SUDO_USER" = root ]; then
  echo "Run it with sudo from the user account: sudo timing/setup.sh" >&2
  exit 1
fi
user=$SUDO_USER
home=$(getent passwd "$user" | cut -d: -f6)
repo=$(cd "$(dirname "$0")/.." && pwd)
toolchain=$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$repo/rust-toolchain.toml")

# Runs a command as the user in the given directory.
as_user() {
  local dir=$1
  shift
  runuser -u "$user" -- env -C "$dir" HOME="$home" \
    PATH="$home/.cargo/bin:/usr/lib/rustup/bin:/usr/local/bin:/usr/bin:/bin" "$@"
}

echo "== Network through USB tethering of a phone"
# The name of the interface contains the hardware address of the phone, so it is matched by pattern.
cat > /etc/netplan/60-usb-tethering.yaml <<'EOF'
network:
  version: 2
  ethernets:
    usb-tethering:
      match:
        name: "enx*"
      dhcp4: true
      optional: true
    usb-tethering-rndis:
      match:
        name: "usb*"
      dhcp4: true
      optional: true
EOF
chmod 600 /etc/netplan/60-usb-tethering.yaml
netplan generate

echo "== Packages"
apt-get update
apt-get install -y build-essential ca-certificates curl git python3 rustup xz-utils

echo "== Node.js $NODE_VERSION"
if [ "$(/usr/local/bin/node --version 2>/dev/null)" != "v$NODE_VERSION" ]; then
  archive="node-v$NODE_VERSION-linux-x64.tar.xz"
  download=$(mktemp -d)
  curl --fail --location --proto '=https' --tlsv1.2 -o "$download/$archive" \
    "https://nodejs.org/dist/v$NODE_VERSION/$archive"
  echo "$NODE_SHA256  $download/$archive" | sha256sum --check
  tar -xJf "$download/$archive" -C /opt
  ln -sf "/opt/node-v$NODE_VERSION-linux-x64/bin/node" /usr/local/bin/node
  rm -r "$download"
fi

echo "== Rust $toolchain"
as_user "$repo" rustup toolchain install "$toolchain" --profile minimal --component clippy,rustfmt \
  --target wasm32-unknown-unknown,wasm32-wasip1
as_user "$repo" cargo --version

echo "== Crates and test vectors"
for dir in "$repo" "$repo/evaluation" "$repo/evaluation/wasm"; do
  as_user "$dir" cargo fetch --locked
done
as_user "$repo/evaluation" python3 vectors/fetch.py

echo "== Hardware clock in local time"
# Windows on the same computer reads the hardware clock as local time. Linux writes UTC to it by
# default, which puts the clock of Windows off by the offset of the time zone after each boot of Linux.
timedatectl set-local-rtc 1 --adjust-system-clock

echo "== Processor core for the measurements"
# The last core with its other hardware thread. The kernel keeps tasks, timer ticks and RCU
# callbacks off it, and run.sh takes the other thread offline during the measurements.
last=$(find /sys/devices/system/cpu -maxdepth 1 -name 'cpu[0-9]*' | sed 's/.*cpu//' | sort -n | tail -n 1)
siblings=$(cat "/sys/devices/system/cpu/cpu$last/topology/thread_siblings_list")
cat > /etc/default/grub.d/90-quansium-timing.cfg <<EOF
GRUB_CMDLINE_LINUX_DEFAULT="\$GRUB_CMDLINE_LINUX_DEFAULT isolcpus=$siblings nohz_full=$siblings rcu_nocbs=$siblings"
EOF
update-grub

echo "== Background services"
for unit in apt-daily.timer apt-daily-upgrade.timer dpkg-db-backup.timer e2scrub_all.timer \
  fstrim.timer fwupd.service fwupd-refresh.timer logrotate.timer man-db.timer motd-news.timer \
  multipathd.service multipathd.socket packagekit.service snapd.service snapd.socket \
  snapd.seeded.service udisks2.service unattended-upgrades.service update-notifier-download.timer \
  update-notifier-motd.timer; do
  if systemctl cat "$unit" > /dev/null 2>&1; then
    systemctl disable --now "$unit" 2> /dev/null || true
    systemctl mask "$unit"
  fi
done

echo
echo "Done. Cores $siblings are reserved for the measurements from the next boot. Reboot now."

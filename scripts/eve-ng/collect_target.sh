#!/usr/bin/env bash
# Run on the Ubuntu SSH target during one isolated EVE-NG trial.
set -euo pipefail

if [[ $# -lt 4 || $# -gt 5 ]]; then
  echo "Usage: sudo bash collect_target.sh INTERFACE TARGET_IP|auto DURATION_SECONDS OUTPUT_DIR [SSH_PORT]" >&2
  exit 2
fi
interface=$1
target_ip=$2
duration=$3
output_dir=$4
ssh_port=${5:-22}

if [[ $EUID -ne 0 ]]; then
  echo "Run this script with sudo so tcpdump can capture the target interface." >&2
  exit 2
fi
if [[ ! $duration =~ ^[0-9]+$ ]] || (( duration < 1 || duration > 3600 )); then
  echo "DURATION_SECONDS must be between 1 and 3600." >&2
  exit 2
fi
if [[ ! $ssh_port =~ ^[0-9]+$ ]] || (( ssh_port < 1 || ssh_port > 65535 )); then
  echo "SSH_PORT must be between 1 and 65535." >&2
  exit 2
fi
for program in ip awk tcpdump journalctl sha256sum; do
  command -v "$program" >/dev/null || { echo "Missing command: $program" >&2; exit 2; }
done
ip link show dev "$interface" >/dev/null
mapfile -t addresses < <(ip -o -4 addr show dev "$interface" scope global | awk '{split($4, address, "/"); print address[1]}')
if [[ $target_ip == auto ]]; then
  if (( ${#addresses[@]} != 1 )); then
    echo "Expected one IPv4 address on $interface; found ${#addresses[@]}. Check DHCP or supply TARGET_IP explicitly." >&2
    exit 2
  fi
  target_ip=${addresses[0]}
elif [[ ! " ${addresses[*]} " == *" $target_ip "* ]]; then
  echo "TARGET_IP $target_ip is not assigned to $interface." >&2
  exit 2
fi
mkdir -p -- "$output_dir"

start=$(date '+%Y-%m-%d %H:%M:%S')
echo "Capture started: $start"
echo "Interface: $interface | protected host: $target_ip:$ssh_port | duration: ${duration}s"
tcpdump -i "$interface" -nn -s 128 -U -w "$output_dir/eve-ng.pcap" \
  "tcp port $ssh_port and host $target_ip" 2>"$output_dir/tcpdump-stats.txt" &
capture_pid=$!
stop_capture() {
  if kill -0 "$capture_pid" 2>/dev/null; then
    kill -INT "$capture_pid" 2>/dev/null || true
    wait "$capture_pid" 2>/dev/null || true
  fi
}
trap stop_capture EXIT INT TERM
sleep "$duration"
stop_capture
trap - EXIT INT TERM
end=$(date '+%Y-%m-%d %H:%M:%S')

journalctl -t sshd -t sshd-session --since "$start" --until "$end" \
  --output=short-iso --no-pager >"$output_dir/auth.log"
printf 'capture_start=%s\ncapture_end=%s\ninterface=%s\ntarget_ip=%s\nssh_port=%s\nlog_timezone=%s\n' \
  "$start" "$end" "$interface" "$target_ip" "$ssh_port" "$(date +%:z)" \
  >"$output_dir/capture-metadata.txt"
(
  cd "$output_dir"
  sha256sum eve-ng.pcap auth.log tcpdump-stats.txt capture-metadata.txt >SHA256SUMS
)
echo "Saved $output_dir/eve-ng.pcap and $output_dir/auth.log"
cat "$output_dir/tcpdump-stats.txt"

#!/usr/bin/env bash
# Generate a bounded failed-password trial from a client inside the isolated lab.
set -euo pipefail

if [[ $# -lt 3 || $# -gt 4 ]]; then
  echo "Usage: bash ssh_failures.sh TARGET_HOST_OR_IP USERNAME ATTEMPTS [SSH_PORT]" >&2
  exit 2
fi
target_host=$1
username=$2
attempts=$3
ssh_port=${4:-22}
if [[ ! $attempts =~ ^[0-9]+$ ]] || (( attempts < 1 || attempts > 20 )); then
  echo "ATTEMPTS must be between 1 and 20." >&2
  exit 2
fi
if [[ ! $ssh_port =~ ^[0-9]+$ ]] || (( ssh_port < 1 || ssh_port > 65535 )); then
  echo "SSH_PORT must be between 1 and 65535." >&2
  exit 2
fi
command -v sshpass >/dev/null || { echo "Install sshpass on the lab client first." >&2; exit 2; }

for (( number=1; number<=attempts; number++ )); do
  if SSHPASS="argus-invalid-$number" sshpass -e ssh \
      -p "$ssh_port" \
      -o PreferredAuthentications=password \
      -o PubkeyAuthentication=no \
      -o NumberOfPasswordPrompts=1 \
      -o ConnectTimeout=5 \
      -o StrictHostKeyChecking=accept-new \
      "$username@$target_host" true >/dev/null 2>&1; then
    echo "Attempt $number unexpectedly succeeded; stop and check the lab account." >&2
    exit 1
  else
    status=$?
    if (( status != 5 )); then
      echo "Attempt $number failed with SSH status $status; check connectivity and password authentication." >&2
      exit 1
    fi
  fi
  echo "Failed-login attempt $number/$attempts confirmed"
  sleep 1
done

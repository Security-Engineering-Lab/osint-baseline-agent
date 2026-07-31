#!/usr/bin/env bash
set -euo pipefail
sudo bash "$(dirname "$0")/setup-firewall.sh"
trap 'sudo iptables -F OUTPUT' EXIT   # завжди скидати правила після завершення, навіть при помилці
python "$(dirname "$0")/../agent.py"

#!/usr/bin/env bash
# Запускайте періодично (напр. перед кожним прогоном agent.py),
# бо IP-адреси RDAP/CT можуть змінюватись.
set -euo pipefail
sudo bash "$(dirname "$0")/setup-firewall.sh"

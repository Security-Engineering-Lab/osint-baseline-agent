#!/usr/bin/env bash
set -euo pipefail

# ==== Egress allowlist для osint-baseline-agent ====
# Дозволяє: loopback, DNS до системного резолвера,
# DNS-over-HTTPS (Cloudflare/Google), RDAP, crt.sh, whois (порт 43).
# Все інше — DROP.

apt-get update -qq
apt-get install -y -qq iptables ipset dnsutils curl >/dev/null

IPSET_NAME="osint_allowlist"

ipset destroy "$IPSET_NAME" 2>/dev/null || true
ipset create "$IPSET_NAME" hash:ip

# Домени, які дозволені для запитів агента.
# Додайте/змініть за потреби.
ALLOWED_DOMAINS=(
  "crt.sh"
  "cloudflare-dns.com"
  "dns.google"
  "rdap.org"
  "rdap.verisign.com"
  "rdap-bootstrap.arin.net"
  "rdap.db.ripe.net"
  "rdap.apnic.net"
  "rdap.lacnic.net"
  "rdap.afrinic.net"
  "whois.iana.org"
  "whois.verisign-grs.com"
  "api.anthropic.com"
  "statsig.anthropic.com"
)

echo "[*] Резолвимо дозволені домени та додаємо IP до ipset..."
for domain in "${ALLOWED_DOMAINS[@]}"; do
  ips=$(dig +short "$domain" A | grep -E '^[0-9]+\.' || true)
  if [ -z "$ips" ]; then
    echo "  [!] Не вдалось зарезолвити $domain — пропускаємо"
    continue
  fi
  for ip in $ips; do
    ipset add "$IPSET_NAME" "$ip" 2>/dev/null || true
    echo "  [+] $domain -> $ip"
  done
done

# ==== Опційно: цільовий домен оцінки (передається через ENV OSINT_TARGET_DOMAIN) ====
if [ -n "${OSINT_TARGET_DOMAIN:-}" ]; then
  target_ips=$(dig +short "$OSINT_TARGET_DOMAIN" A | grep -E '^[0-9]+\.' || true)
  for ip in $target_ips; do
    ipset add "$IPSET_NAME" "$ip" 2>/dev/null || true
    echo "  [+] target:$OSINT_TARGET_DOMAIN -> $ip"
  done
fi

echo "[*] Налаштовуємо iptables OUTPUT chain..."

# Скидаємо попередні правила OUTPUT (обережно — тільки для цього контейнера)
iptables -F OUTPUT

# Дозволити loopback
iptables -A OUTPUT -o lo -j ACCEPT

# Дозволити вже встановлені з'єднання (відповіді)
iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# Дозволити DNS (UDP/TCP 53) до системного резолвера — потрібен для самого dig/curl
iptables -A OUTPUT -p udp --dport 53 -j ACCEPT
iptables -A OUTPUT -p tcp --dport 53 -j ACCEPT

# Дозволити HTTPS (443) та whois (43) лише до IP з allowlist
iptables -A OUTPUT -p tcp --dport 443 -m set --match-set "$IPSET_NAME" dst -j ACCEPT
iptables -A OUTPUT -p tcp --dport 43  -m set --match-set "$IPSET_NAME" dst -j ACCEPT
iptables -A OUTPUT -p tcp --dport 80  -m set --match-set "$IPSET_NAME" dst -j ACCEPT

# Все інше вихідне — заборонити
iptables -A OUTPUT -j DROP

echo "[*] Firewall встановлено. Поточні правила:"
iptables -L OUTPUT -v -n
echo "[*] Allowlist IP:"
ipset list "$IPSET_NAME"

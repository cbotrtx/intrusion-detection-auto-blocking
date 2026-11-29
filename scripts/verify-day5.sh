#!/usr/bin/env bash
# Day 5 verification: Fail2ban detects WAF blocks, bans through nftables, alerts.
# Uses 127.0.0.2 as the attacker; 127.0.0.1 (you) is never banned. Needs sudo.
cd "$(dirname "$0")/.." || exit 1
PASS=0; FAIL=0
check() {
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "PASS  $1 ($3)"
  else FAIL=$((FAIL+1)); echo "FAIL  $1 (expected $2, got $3)"; fi
}
S=https; H=app1.lab.test; A=127.0.0.2
t() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 --interface "$1" "$S://$H/${2:-}"; }
F2B() { sudo fail2ban-client "$@" 2>/dev/null; }

echo "== configuration =="
check "fail2ban running" active "$(systemctl is-active fail2ban)"
check "nginx-waf jail loaded" 1 "$(F2B status | grep -c 'nginx-waf')"
n=0; for j in nginx-bad-request nginx-botsearch nginx-waf; do F2B get $j actions | grep -q nftables && n=$((n+1)); done
check "all 3 jails ban via nftables" 3 "$n"
check "alert action attached" 1 "$(F2B get nginx-waf actions | grep -c 'lab-alert')"
check "operator address ignored" 1 "$(F2B get nginx-waf ignoreip | grep -c '127.0.0.1')"
check "alert script owner/mode" "root 755" "$(stat -c '%U %a' /usr/local/bin/lab_alert.py)"
check "alert log mode/owner" "640 root:adm" "$(stat -c '%a %U:%G' /var/log/lab-alerts.jsonl)"
g=$(grep -c ' status=403 ' /var/log/nginx/lab-access.log)
m=$(sudo fail2ban-regex /var/log/nginx/lab-access.log /etc/fail2ban/filter.d/nginx-waf.conf | grep '^Lines:' | grep -oE '[0-9]+ matched' | grep -oE '[0-9]+')
check "filter matches every WAF 403" "$g" "$m"

echo "== live attack from $A =="
F2B set nginx-waf unbanip $A > /dev/null; sleep 1
START=$(date +%s)
BEFORE=$(sudo grep -c '"event": "ban"' /var/log/lab-alerts.jsonl)
check "attacker reaches site first" 200 "$(t $A)"
n403=0; cut=no
for i in 1 2 3 4 5 6 7 8; do
  c=$(t $A "v5-$START-$i?id=1%27%20OR%20%271%27%3D%271")
  [ "$c" = 403 ] && n403=$((n403+1))
  [ "$c" = 000 ] && { cut=yes; break; }
  sleep 1
done
sleep 2
check "WAF blocked 1 to 5 attacks before the ban" yes "$([ $n403 -ge 1 ] && [ $n403 -le 5 ] && echo yes || echo no)"
check "ban kicked in during the attack" yes "$cut"
check "attacker banned by fail2ban" 1 "$(F2B status nginx-waf | grep -c "$A")"
check "attacker cut off" 000 "$(t $A)"
check "operator unaffected" 200 "$(t 127.0.0.1)"
check "ban alert written" 1 "$(( $(sudo grep -c '"event": "ban"' /var/log/lab-alerts.jsonl) - BEFORE ))"
check "ban alert in journal" 1 "$(journalctl -t lab-alert --since "@$START" --no-pager -o cat | grep -c "^BAN $A")"
F2B set nginx-waf unbanip $A > /dev/null; sleep 1
check "unban restores access" 200 "$(t $A)"

echo "== regression =="
check "Day 3 suite" "0 failed" "$(cd ~/security-lab/nginx-modsecurity-waf-lab && ./scripts/verify-day3.sh 2>&1 | tail -n 1 | grep -oE '[0-9]+ failed')"

echo "== $PASS passed, $FAIL failed =="
[ "$FAIL" -eq 0 ]

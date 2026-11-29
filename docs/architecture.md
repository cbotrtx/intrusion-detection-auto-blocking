# Architecture

- Detection: ModSecurity (Day 3) answers attacks with 403 and NGINX logs them in lab-access.log.
- Decision: Fail2ban jail nginx-waf counts 403s per client: 5 within 10 minutes means a 1 hour ban. 127.0.0.1/32 is ignored.
- Enforcement: the nftables action keeps a set of banned addresses in table inet f2b-table, checked by a chain on the input hook at priority filter - 1. That runs before UFW's chains (priority 0), so it also applies on loopback.
- Alerting: the lab-alert action runs /usr/local/bin/lab_alert.py on ban and unban. It appends JSON to /var/log/lab-alerts.jsonl and writes to the journal under the tag lab-alert.
- Config load order: jail.conf, jail.d/*.conf, jail.local, jail.d/*.local. That is why jail.local overrides defaults-debian.conf.

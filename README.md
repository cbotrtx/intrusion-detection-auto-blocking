# intrusion-detection-auto-blocking

Day 5 of a five-day hands-on security lab on my own Ubuntu 26.04 laptop. Fail2ban turns my ModSecurity WAF's detections into automatic firewall bans, enforced with nftables, with a JSON and journal alert for every ban. On the way I found that my Day 1 Fail2ban bans never actually blocked anything on loopback.

## Problem

Days 1 to 4 detect and log attacks, but an attacker can keep trying forever: the WAF blocks each request, and nobody acts on the pattern. Day 1 had Fail2ban, but it watched different logs, and as it turned out, its bans were cosmetic for loopback traffic.

## Architecture

~~~
attacker 127.0.0.2 --HTTPS--> NGINX + ModSecurity (Day 2/3) --403--> /var/log/nginx/lab-access.log
                                                                        |
                                         Fail2ban jail nginx-waf (5 blocks in 10 min)
                                                |                       |
                        nftables table f2b-table              /usr/local/bin/lab_alert.py
                        (hook input, priority -1,              -> /var/log/lab-alerts.jsonl
                         runs before UFW)                      -> journal (journalctl -t lab-alert)
                                                |
                        attacker gets connection refused for 1 h; 127.0.0.1 is never banned
~~~

## Implementation

1. Preflight: Fail2ban 1.1.0, jails nginx-bad-request and nginx-botsearch, `banaction = ufw` (D5-01).
2. Manual ban test: UFW listed a REJECT rule for 127.0.0.2, but 127.0.0.2 still got 200. Cause: UFW's before.rules accept all loopback traffic before user rules (D5-02, D5-F01).
3. Proved by hand that an nftables chain at priority -1 blocks the attacker and not me (D5-03).
4. New filter and jail `nginx-waf` on lab-access.log, banning through nftables; the filter matched exactly the 403s grep found (D5-04).
5. Attack test: ban about 90 ms after the 5th WAF block; attacker 000, operator 200 (D5-05).
6. Alert action `lab-alert` with an argument-validating Python script; a plain reload did not attach it, `reload --restart nginx-waf` did (D5-06, D5-06b).
7. Switched the default banaction to nftables, fixing the Day 1 jails too (D5-07).
8. `scripts/verify-day5.sh`: 18 checks, also after a reboot (D5-08, D5-09).

## Testing

~~~
./scripts/verify-day5.sh     # 18 checks incl. a live attack from 127.0.0.2; exit 0 only if all pass
~~~

## Results

| Check | Before | After |
|---|---|---|
| Manual ban of 127.0.0.2 (Day 1 jail) | UFW rule present, attacker still 200 | attacker 000, operator 200 |
| WAF 403s watched by Fail2ban | no jail for them | nginx-waf, 45 of 45 matched |
| Time from 5th WAF block to ban | n/a | about 90 ms |
| Alert on ban | none | JSON line + journal, with attacked paths |
| verify-day5.sh | n/a | 18 passed, 0 failed, also after reboot |

## Findings and observations

| ID | Type | What | Action |
|---|---|---|---|
| D5-F01 | Finding, Medium in this lab | Fail2ban bans via UFW do not block loopback traffic: UFW accepts `-i lo` before user rules. Fail2ban and UFW both report a ban that does nothing | All jails ban via nftables (own chain at priority -1); proven before and after |
| D5-O01 | Observation | `fail2ban-client reload` reported OK but did not attach a new action to a running jail | Use `reload --restart <jail>` and check `get <jail> actions` |
| D5-O02 | Observation | Day 1 jails watched 400s and error.log, not WAF blocks | New nginx-waf jail |
| D5-O03 | Observation | Catch-all and port-80 probes go to the default access.log (Day 4, D4-O03) and are not covered by nginx-waf | Future work |

Scope of D5-F01: a ban of a remote address arriving on Wi-Fi or Ethernet would work with UFW. The general lesson is to test the enforcement path, not the ban list.

## Security of the response itself

- `127.0.0.1/32` is in `ignoreip`, so the operator cannot lock themselves out.
- Fail2ban runs actions as root. `lab_alert.py` validates the IP with the ipaddress module, cleans the jail name, and refuses anything else; an injection attempt (`127.0.0.2; touch /tmp/pwned`) was refused with exit 2.
- The alert log is 640 root:adm, pre-created, never world-readable.

## Limitations

- Loopback lab: the attacker is a second loopback address, not a real remote host.
- Fail2ban reacts to logs, so the first 5 attacks are still processed (and blocked) by the WAF.
- An attacker with many addresses is only slowed down.
- Backends are shell jobs, not services (as in Day 2).

## Repository layout

~~~
configs/fail2ban/   filter.d/nginx-waf.conf, jail.d/lab-waf.local, action.d/lab-alert.conf, jail.local (+ .diff)
scripts/            lab_alert.py, verify-day5.sh
evidence/           redacted test results
docs/, reports/     architecture, implementation, security analysis, assessments
~~~

## License

MIT. See LICENSE.

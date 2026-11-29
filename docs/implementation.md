# Implementation (reproduce)

Prerequisite: Days 2 and 3 running, Fail2ban installed (Day 1).

~~~
sudo tar czf ~/backups/fail2ban-before.tar.gz -C / etc/fail2ban
sudo cp configs/fail2ban/filter.d/nginx-waf.conf /etc/fail2ban/filter.d/
sudo cp configs/fail2ban/action.d/lab-alert.conf /etc/fail2ban/action.d/
sudo cp configs/fail2ban/jail.d/lab-waf.local /etc/fail2ban/jail.d/
sudo install -m 755 -o root -g root scripts/lab_alert.py /usr/local/bin/lab_alert.py
sudo install -m 640 -o root -g adm /dev/null /var/log/lab-alerts.jsonl
# set banaction = nftables in jail.local (see configs/fail2ban/jail.local.diff)
sudo fail2ban-regex /var/log/nginx/lab-access.log /etc/fail2ban/filter.d/nginx-waf.conf
sudo fail2ban-client -t && sudo fail2ban-client reload --restart
./scripts/verify-day5.sh
~~~

## Lessons

- A ban list is not proof of blocking. Test from the attacker's side.
- Netfilter priority decides who wins: a chain at -1 runs before UFW at 0.
- After changing a jail's actions, restart the jail and check get <jail> actions.
- Anything run as root from a log-driven tool must validate its input.

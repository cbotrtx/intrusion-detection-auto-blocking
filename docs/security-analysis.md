# Security analysis

## D5-F01: cosmetic bans on loopback

UFW's before.rules contain -A ufw-before-input -i lo -j ACCEPT, evaluated before the user rules where Fail2ban's ufw action inserts its REJECT. A manual ban of 127.0.0.2 produced a visible UFW rule while 127.0.0.2 still received 200. Risk: false confidence; any untrusted traffic arriving over loopback (local tunnels, proxies) would never be blocked. Fix: banaction nftables for every jail; verified 000 for the attacker and 200 for the operator, before and after reboot.

## Response safety

- Self-lockout prevented by ignoreip 127.0.0.1/32.
- Ban duration is limited (1 h), so a false positive heals itself.
- The alert script treats its arguments as untrusted input.

## Residual risk

- Log-driven blocking reacts after the fact (about 90 ms here) and is evaded by rotating addresses.
- Catch-all probes in the default access.log are not yet covered (D5-O03).

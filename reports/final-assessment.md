# Final assessment, 2026-11-29

| Check | Result |
|---|---|
| All jails enforce via nftables | yes (3 of 3) |
| Attacker banned after repeated WAF blocks | yes, about 90 ms after the 5th |
| Attacker cut off / operator unaffected | 000 / 200 |
| Alert on ban and unban | JSON + journal |
| Injection attempt against alert script | refused (exit 2) |
| verify-day5.sh, also after reboot | 18 passed, 0 failed |

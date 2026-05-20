# Detections & Rules

## Wazuh Custom Rules

### Rule 40112 - SSH Brute Force (CRITICAL, Level 12)

**File:** `rules/local_rules.xml`

```xml
<rule id="40112" level="12" frequency="8" timeframe="120">
    <if_sid>5710</if_sid>
    <same_source_ip />
    <description>SSH_Brute_Force - Multiple invalid user attempts detected from same source</description>
</rule>
```

- **Logic:** 8+ SSH authentication failures from same IP in 120 seconds
- **Base rule:** 5710 (SSH authentication failure)
- **MITRE ATT&CK:** T1110 (Brute Force), T1078 (Valid Accounts)

### Noise Reduction Rules

| Rule ID | Base Rule | Level | Description |
|---------|-----------|-------|-------------|
| 100002 | 5502 | 0 | Suppress PAM session closed (reduces 96% noise) |
| 100003 | 5501 | 3 | PAM session opened |
| 100004 | 5402 | 3 | sudo to root |
| 100005 | 5715 | 3 | SSH auth success |

## Active Response

**Trigger rules:** 5712, 5763  
**Action:** `firewall-drop` (iptables)  
**Timeout:** 600 seconds  
**Scope:** Manager (local) + Agent 001 (defined-agent)  
**Whitelist:** Admin workstation IP (excluded from blocking)

### Test Results (15/05/2026)

- 10 SSH attempts with user "hacker" from Windows Host to Server01
- Rule 5710 fired 10 times
- Rule 5712 fired 1 time (aggregated)
- Telegram alert sent with IP, port, username, timestamp
- Whitelist protected admin IP from blocking
- Any other IP would be blocked in iptables for 600s

## Suricata IDS (pfSense)

**Version:** 7.0.11  
**Interface:** em0 (WAN)  
**Mode:** IDS (detection only)  
**Rulesets:**
- Emerging Threats Open (~50,000+ rules)
- Snort GPLv2 Community Rules

### Notable Alerts

| SID | Description |
|-----|-------------|
| 2200073 | SURICATA IPv4 invalid checksum |
| 2200075 | SURICATA UDPv4 invalid checksum |

*Note: Checksum alerts caused by hardware offloading; disabled in pfSense settings.*

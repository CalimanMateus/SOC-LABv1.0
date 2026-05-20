# Integrations

## Wazuh → Telegram

**Script:** `webhook-scripts/wazuh-telegram.py`  
**Configuration file:** `configs/ossec-sample.conf`

- Triggers on level >= 3 for agent "server01"
- Sends formatted message with timestamp, username, source IP, port, rule ID, level
- Includes full log preview (MarkdownV2 formatting)
- 10-second cooldown per source IP to prevent spam
- Filters out localhost events (::1, 127.0.0.1)

### Message Format
```
🚨 Wazuh Alert Notification
Time: YYYY-MM-DD HH:MM:SS
Username: attacker
Source IP: X.X.X.X
Source Port: 12345
Agent: server01
Rule ID: 5712
Level: 10
Full Log: ...
```

## Wazuh → TheHive → Slack

**Script:** `webhook-scripts/custom-thehive.py`  
**TheHive Config:** `configs/thehive-application.conf`

### Flow
1. Wazuh alert level >= 7 triggers the integration
2. Script transforms Wazuh alert into TheHive alert format
3. Sends to TheHive API at `http://127.0.0.1:9000/api/v1/alert`
4. On success, sends notification to Slack channel

### TheHive Alert Mapping
| Wazuh Field | TheHive Field |
|-------------|---------------|
| rule.description | title |
| rule.id + agent | description |
| rule.level | severity (3/2/1) |
| timestamp | date |
| rule.groups | tags |
| - | tlp (1-2 based on severity) |

### Severity Mapping
- Level >= 12: severity 3 (red_circle in Slack)
- Level >= 7: severity 2 (warning in Slack)
- Level < 7: severity 1 (info in Slack)

## Wazuh → pfSense Syslog

Configured in pfSense `/var/etc/syslog.d/remote.conf`:
```
*.* @SOC_SERVER_IP
```

- Suricata alerts sent as syslog (facility local1, level notice)
- Received by Wazuh on UDP port 514
- Allowed IPs: LAB_NETWORK/24

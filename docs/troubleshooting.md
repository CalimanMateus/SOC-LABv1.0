# Troubleshooting Guide

## Common Issues & Solutions

### 1. Wazuh Integration stops after log rotation
**Problem:** Integratord loses file handle on `alerts.json` after rotation  
**Solution:** `sudo systemctl restart wazuh-manager`

### 2. Syslog forwarding not working from pfSense
**Problem:** pfSense syslogd started with `-s` (secure mode) flag  
**Solution:** Ensure syslogd is not in secure mode; verify `/var/etc/syslog.d/remote.conf` contains `*.* @SOC_SERVER_IP`

### 3. Suricata checksum alerts flooding logs
**Problem:** Hardware offloading causes invalid checksum alerts (SID 2200073, 2200075)  
**Solution:** Disable hardware offloading in pfSense: System > Advanced > Networking

### 4. pfSense SSH login protection blocking admin
**Problem:** Login Protection blocks IP after multiple failed SSH attempts  
**Solution:** Wait for timeout or access via WebGUI to unblock

### 5. Wazuh Dashboard displays `localhost` image URLs
**Problem:** Front-end files reference `http://localhost:8081/...` instead of relative paths  
**Solution:** Use relative paths: `/wp-content/uploads/...` instead of absolute localhost URLs

### 6. CSS changes not reflecting
**Problem:** Browser caching old CSS version  
**Solution:** Increment version in `functions.php` or force refresh (Ctrl+F5)

## Verification Commands

### Wazuh Status
```bash
sudo systemctl status wazuh-manager
sudo systemctl status wazuh-indexer
sudo systemctl status wazuh-dashboard
sudo /var/ossec/bin/wazuh-control status
```

### Active Response
```bash
sudo iptables -L INPUT -n | grep DROP
sudo tail -20 /var/ossec/logs/active-responses.log
```

### TheHive
```bash
curl http://127.0.0.1:9000/api/status
curl http://127.0.0.1:9201/_cluster/health?pretty
sudo journalctl -u thehive -n 50 --no-pager
```

### Agents
```bash
sudo /var/ossec/bin/agent_control -l
```

### Suricata (pfSense)
```bash
cat /var/log/suricata/suricata_em046213/alerts.log
```

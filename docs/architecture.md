# SOC Lab Architecture

## Topology

```
Windows Host (Admin/Attacker)     Server01 (Target)         serversoc (SIEM/SOAR)       pfSense (Firewall/IDS)
    YOUR_IP                           TARGET_IP                 SOC_SERVER_IP              FIREWALL_IP
        |                                |                            |                        |
        +--------------------------------+----------------------------+------------------------+
                                          ^
                                    Network: 192.168.0.0/24
                                    Gateway: 192.168.0.1
```

## Virtual Machines

| VM | OS | RAM | vCPU | Disk | IP | Role |
|----|----|-----|------|------|----|------|
| **serversoc** | Ubuntu 24.04 LTS Server + XFCE | 8 GB | 4 | 50 GB | SOC_SERVER_IP | Wazuh Manager + Indexer + Dashboard, TheHive |
| **Server01** | Ubuntu 24.04 LTS Server | 2 GB | 2 | 25 GB | TARGET_IP | Wazuh Agent, attack target |
| **pfSense** | pfSense CE 2.8.1 (FreeBSD) | 2 GB | 2 | 10 GB | FIREWALL_IP | Firewall, Suricata IDS, syslog forward |

## Services

### serversoc (SOC_SERVER_IP)
| Port | Service | Purpose |
|------|---------|---------|
| 22/TCP | SSH | Remote access |
| 443/TCP | Wazuh Dashboard | SIEM web UI |
| 514/UDP | Wazuh Remoted | Syslog reception from pfSense |
| 9000/TCP | TheHive | SOAR web UI |
| 1514/TCP | Wazuh Remoted | Agent communication |
| 1515/TCP | Wazuh Authd | Agent registration |
| 9200/TCP | Wazuh Indexer | OpenSearch API |

### Server01 (TARGET_IP)
| Port | Service | Purpose |
|------|---------|---------|
| 22/TCP | SSH | Remote access / brute force target |

### pfSense (FIREWALL_IP)
| Port | Service | Purpose |
|------|---------|---------|
| 22/TCP | SSH | Remote access |
| 443/TCP | WebGUI | pfSense administration |
| 514/UDP | syslogd | Syslog forwarding to Wazuh |

## Alert Pipeline

```
Agent (Server01) --> Wazuh Manager --> Rule Evaluation -->
    |--> Telegram (level >= 3, agent server01 events)
    |--> Active Response (rules 5712/5763 -> iptables block 600s)
    |--> TheHive (level >= 7, via custom-thehive script) --> Slack
```

## IDS Pipeline

```
Network Traffic --> Suricata (pfSense em0) -->
    |--> Local log (/var/log/suricata/.../alerts.log)
    |--> Syslog output (local1.notice)
    |--> syslogd forward --> Wazuh (UDP 514)
    |--> Wazuh analysisd --> alerts.json --> Dashboard
```

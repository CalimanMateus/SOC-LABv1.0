<p align="center">
  <img src="./architecture/soc-diagram.png" width="900">
</p>

# 🚀 SOC Lab — Wazuh + TheHive + Suricata IDS

**Laboratório de Security Operations Center (SOC)** desenvolvido em ambiente virtualizado com foco em **detecção de ameaças**, **correlação de eventos**, **centralização de logs** e **automação de alertas** utilizando ferramentas *open-source*.

O projeto simula um pipeline completo de detecção e resposta integrando **SIEM**, **IDS** e **SOAR** em ambiente controlado.

<p align="center">
  <img src="https://img.shields.io/badge/Wazuh-4.14.5-005571?style=for-the-badge&logo=wazuh&logoColor=white">
  <img src="https://img.shields.io/badge/TheHive-5-FFD700?style=for-the-badge&logo=thehive&logoColor=black">
  <img src="https://img.shields.io/badge/Suricata-7-2C3E50?style=for-the-badge&logo=suricata&logoColor=white">
  <img src="https://img.shields.io/badge/pfSense-CE-212121?style=for-the-badge&logo=pfsense&logoColor=white">
  <img src="https://img.shields.io/badge/OpenSearch-2-005EB8?style=for-the-badge&logo=opensearch&logoColor=white">
  <img src="https://img.shields.io/badge/Ubuntu-24.04-E95420?style=for-the-badge&logo=ubuntu&logoColor=white">
  <img src="https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white">
  <img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white">
  <img src="https://img.shields.io/badge/Zabbix-7-FF0000?style=for-the-badge&logo=zabbix&logoColor=white">
  <img src="https://img.shields.io/badge/Slack-4A154B?style=for-the-badge&logo=slack&logoColor=white">
  <img src="https://img.shields.io/badge/Telegram-26A5E4?style=for-the-badge&logo=telegram&logoColor=white">
  <img src="https://img.shields.io/badge/VirtualBox-183A61?style=for-the-badge&logo=virtualbox&logoColor=white">
</p>

---

## 🔄 Detection Pipeline

<p align="center">
  <img src="./architecture/network-flow.png" width="850">
</p>

---

## 🧩 Stack Utilizada

| Categoria | Tecnologia |
|-----------|------------|
| SIEM / XDR | Wazuh 4.14.5 |
| SOAR | TheHive 5 |
| IDS | Suricata 7 |
| Firewall | pfSense CE |
| Indexação | OpenSearch |
| SO | Ubuntu Server 24.04 |
| Virtualização | VirtualBox |
| Monitoramento | Zabbix + Docker |
| Alertas | Telegram + Slack |
| Automação | Python + Webhooks |

---

## 🖥️ Ambiente do Laboratório

| VM | Função |
|----|--------|
| **serversoc** | Wazuh Manager + Indexer + Dashboard + TheHive |
| **server01** | Alvo monitorado (Wazuh Agent) |
| **pfSense** | Firewall + Suricata IDS |
| **Attack Host** | Simulação de SSH brute force |

---

## ⚔️ Cenários Simulados

- SSH brute force contra servidor Linux
- Correlação de múltiplas falhas de autenticação
- Active Response automatizado (firewall-drop)
- Ingestão centralizada de logs IDS via syslog
- Syslog forwarding pfSense → Wazuh
- Alertas em tempo real (Telegram + Slack)
- Pipeline SIEM + IDS + SOAR integrado

---

## 🧠 Detection Flow

```
Attack Host
     ↓
SSH Brute Force
     ↓
auth.log
     ↓
Wazuh Agent
     ↓
Wazuh analysisd
     ↓
Rule 5710 / Rule 5712 / Rule 40112
     ↓
+-----------------------------+
| Telegram Alerts             |
| TheHive Alerts / Cases      |
| Active Response (iptables)  |
+-----------------------------+
```

---

## 🚨 Eventos Detectados

| Rule ID | Descrição | Nível |
|---------|-----------|-------|
| 5710 | SSH authentication failure | 5 |
| 5712 | SSH brute force detected | 10 |
| 40112 | Custom correlation rule | 12 |

> A regra customizada **40112** correlaciona múltiplas falhas SSH do mesmo IP em uma janela temporal de 120s, elevando automaticamente a criticidade do alerta.

---

## 🔗 Integrações Implementadas

| Origem | Destino | Tipo |
|--------|---------|------|
| Wazuh | TheHive | Webhook / API |
| Wazuh | Telegram | Bot |
| Wazuh | Slack | Webhook |
| pfSense / Suricata | Wazuh | Syslog (UDP 514) |
| Wazuh | iptables | Active Response (firewall-drop) |

---

## 🛡️ Recursos Demonstrados

- Custom Rules (Wazuh)
- Event Correlation
- Threat Detection
- IDS Monitoring (Suricata)
- Syslog Centralization
- Active Response
- Vulnerability Detection
- File Integrity Monitoring (FIM)
- Threat Hunting
- Dashboard Monitoring

---

## 📸 Screenshots

| Visão | Arquivo |
|-------|---------|
| MITRE ATT&CK | `screenshots/mitre-attack.png` |
| Wazuh — Rule 5712 | `screenshots/wazuh-rule-5712.png` |
| Wazuh — Rule 40112 | `screenshots/wazuh-rule-40112.png` |
| Wazuh — Agent Server01 | `screenshots/wazuh-agent-server01.png` |
| TheHive Alert | `screenshots/thehive-alert.png` |
| Telegram Alert | `screenshots/telegram-alert.jpeg` |
| Slack Alert | `screenshots/slack-alert.png` |
| Suricata Alerts | `screenshots/suricata-alerts.png` |
| Suricata Rules | `screenshots/suricata-rules.png` |
| Suricata Syslog | `screenshots/suricata-syslog.png` |
| Threat Hunting | `screenshots/threat-hunting.png` |
| Zabbix Monitoring | `screenshots/zabbix-monitoring.jfif` |

---

## 📂 Estrutura do Repositório

```
├── README.md
├── architecture/
│   ├── soc-diagram.png
│   └── network-flow.png
├── screenshots/
├── rules/
│   └── local_rules.xml
├── configs/
│   ├── ossec-sample.conf
│   ├── agent-ossec-sample.conf
│   ├── suricata-sample.yaml
│   ├── thehive-application.conf
│   ├── pfsense-syslog.conf
│   └── pfsense-firewall-rules.txt
├── webhook-scripts/
│   ├── wazuh-telegram.py
│   └── custom-thehive.py
├── logs/
│   ├── ssh-brute-force-alert.json
│   ├── wazuh-alerts-sample.json
│   └── suricata-alerts-sample.log
└── docs/
    ├── architecture.md
    ├── detections.md
    ├── integrations.md
    └── troubleshooting.md
```

---

## ⚠️ Observações

- Projeto desenvolvido exclusivamente para **fins educacionais**, troubleshooting e validação de integrações entre ferramentas de segurança em ambiente controlado.
- As VMs utilizadas no laboratório são **efêmeras** e não representam ambiente de produção.
- IPs, tokens, credenciais e endpoints foram **removidos ou ofuscados** por segurança.

---

## 🧪 Conceitos Aplicados

**SIEM** · **SOAR** · **IDS** · Threat Detection · Threat Hunting · Event Correlation · Syslog · Linux · Blue Team · Security Monitoring · MITRE ATT&CK

---

## 📌 Tecnologias

`Wazuh` `TheHive` `Suricata` `pfSense` `OpenSearch` `Ubuntu` `Docker` `Python` `Slack API` `Telegram Bot API` `VirtualBox`

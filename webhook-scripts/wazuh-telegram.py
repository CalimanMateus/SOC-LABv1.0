#!/usr/bin/env python3
import time, json, os, re, requests, sys
from datetime import datetime, timedelta

TOKEN = "YOUR_BOT_TOKEN"
CHAT_ID = "YOUR_CHAT_ID"
ALERT_FILE = "/var/ossec/logs/alerts/alerts.json"
MIN_LEVEL = 7
AGENT_NAME = "server01"

# Cooldown: evita enviar múltiplos alertas para o mesmo srcip em menos de X segundos
last_alert = {}
ALERT_COOLDOWN = timedelta(seconds=10)

def escape_md(text):
    if not isinstance(text, str):
        text = str(text)
    return re.sub(r'([_*\[\]()~`>#+\-=|{}.!])', r'\\\1', text)

def send_telegram(msg):
    try:
        r = requests.post(f"https://api.telegram.org/bot{TOKEN}/sendMessage",
                          json={"chat_id": CHAT_ID, "text": msg, "parse_mode": "MarkdownV2"},
                          timeout=10)
        if r.status_code != 200:
            print(f"Erro: {r.status_code}")
    except Exception as e:
        print(f"Exceção: {e}")

def extract_from_log(full_log):
    """Extrai username, srcip, srcport do full_log."""
    username = "unknown"
    srcip = "unknown"
    srcport = "unknown"
    
    # Username
    user_match = re.search(r'Failed password for (?:invalid user )?(\S+)', full_log, re.IGNORECASE)
    if user_match:
        username = user_match.group(1)
    else:
        user_match = re.search(r'user[= ](\S+)|for user (\S+)|invalid user (\S+)', full_log, re.IGNORECASE)
        if user_match:
            username = user_match.group(1) or user_match.group(2) or user_match.group(3) or "unknown"
    
    # IP e porta
    ip_match = re.search(r'from (\S+) port (\d+)', full_log)
    if ip_match:
        srcip = ip_match.group(1)
        srcport = ip_match.group(2)
    else:
        ip_match = re.search(r'rhost=(\S+)', full_log)
        if ip_match:
            srcip = ip_match.group(1)
    return username, srcip, srcport

def process_alert(alert):
    rule = alert.get('rule', {})
    level = rule.get('level', 'N/A')
    rule_id = rule.get('id', 'N/A')
    full_log = alert.get('full_log', '')
    
    username, srcip, srcport = extract_from_log(full_log)
    
    # Se for ataque local (localhost), ignora completamente (não envia e não afeta cooldown)
    if srcip in ['::1', '127.0.0.1', 'localhost']:
        print(f"Ignorado (localhost): Regra {rule_id} - {srcip}")
        return
    
    now = datetime.now()
    # Cooldown por srcip
    if srcip in last_alert and now - last_alert[srcip] < ALERT_COOLDOWN:
        print(f"Alerta suprimido (cooldown {ALERT_COOLDOWN.total_seconds()}s): Regra {rule_id} - {srcip}")
        return
    last_alert[srcip] = now
    
    # Timestamp
    ts = alert.get('timestamp', '')
    try:
        dt = datetime.fromisoformat(ts.replace('Z', '+00:00'))
        ts = dt.strftime("%Y-%m-%d %H:%M:%S")
    except:
        pass
    
    msg = f"*🚨 Wazuh Alert Notification*\n\n"
    msg += f"🕒 *Time:* `{escape_md(ts)}`\n"
    msg += f"👤 *Username:* `{escape_md(username)}`\n"
    msg += f"🌐 *Source IP:* `{escape_md(srcip)}`\n"
    if srcport != "unknown":
        msg += f"🚪 *Source Port:* `{escape_md(srcport)}`\n"
    msg += f"💻 *Agent:* {escape_md(AGENT_NAME)}\n\n"
    msg += f"🆔 *Rule ID:* `{escape_md(rule_id)}`\n"
    msg += f"🧱 *Level:* *{escape_md(str(level))}*\n\n"
    msg += f"🔍 *Full Log:*\n```\n{escape_md(full_log[:400])}\n```"
    
    send_telegram(msg)
    print(f"Enviado: Regra {rule_id} (Nível {level}) de {srcip}")

def tail_alerts():
    print(f"Monitorando {ALERT_FILE} para {AGENT_NAME} (nível >= {MIN_LEVEL})...")
    try:
        with open(ALERT_FILE, 'r') as f:
            f.seek(0, os.SEEK_END)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(1)
                    continue
                try:
                    alert = json.loads(line)
                    if alert.get('agent', {}).get('name') == AGENT_NAME and int(alert.get('rule', {}).get('level', 0)) >= MIN_LEVEL:
                        process_alert(alert)
                except:
                    pass
    except FileNotFoundError:
        print(f"Arquivo {ALERT_FILE} não encontrado.")
        sys.exit(1)

if __name__ == "__main__":
    tail_alerts()

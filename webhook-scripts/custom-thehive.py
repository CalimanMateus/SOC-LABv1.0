#!/usr/bin/env python3
"""
Wazuh TheHive Integration Script
Receives Wazuh alerts and forwards them to TheHive v1 API
"""

import sys
import json
import os
import urllib.request
import urllib.error
import base64
import uuid
from datetime import datetime


def create_thehive_alert(wazuh_alert):
    rule = wazuh_alert.get("rule", {})
    agent = wazuh_alert.get("agent", {})
    agent_name = agent.get("name", "unknown") if isinstance(agent, dict) else str(agent)
    rule_desc = rule.get("description", "No description")
    rule_level = rule.get("level", 0)
    rule_id = rule.get("id", "unknown")
    timestamp = wazuh_alert.get("timestamp", "")
    full_log = wazuh_alert.get("full_log", "")
    location = wazuh_alert.get("location", "")
    groups = rule.get("groups", [])

    severity = 3 if rule_level >= 12 else (2 if rule_level >= 7 else 1)
    tlp = 1 if severity <= 2 else 2

    description = f"**Wazuh Rule:** {rule_id} - {rule_desc}\n"
    description += f"**Agent:** {agent_name}\n"
    description += f"**Location:** {location}\n"
    if full_log:
        description += f"**Alert Details:**\n```\n{full_log[:2000]}\n```"

    source_ref = f"wazuh-{rule_id}-{uuid.uuid4().hex[:12]}"

    tags = ["wazuh", f"rule:{rule_id}", f"level:{rule_level}"] + groups

    epoch_ms = None
    if timestamp:
        try:
            epoch_ms = int(datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp() * 1000)
        except (ValueError, TypeError):
            try:
                epoch_ms = int(float(timestamp) * 1000)
            except (ValueError, TypeError):
                pass

    alert = {
        "title": f"[Wazuh] {rule_desc[:200]}",
        "description": description[:5000],
        "severity": severity,
        "date": epoch_ms,
        "type": "wazuh",
        "source": "wazuh",
        "sourceRef": source_ref,
        "tags": tags,
        "tlp": tlp,
        "pap": 1,
    }

    return {k: v for k, v in alert.items() if v is not None}


SLACK_WEBHOOK = "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"


def send_to_slack(wazuh_alert, thehive_id=None):
    rule = wazuh_alert.get("rule", {})
    agent = wazuh_alert.get("agent", {})
    agent_name = agent.get("name", "unknown") if isinstance(agent, dict) else str(agent)
    rule_level = rule.get("level", 0)
    rule_id = rule.get("id", "unknown")
    rule_desc = rule.get("description", "No description")
    full_log = wazuh_alert.get("full_log", "")

    if rule_level >= 12:
        icon = ":red_circle:"
    elif rule_level >= 7:
        icon = ":warning:"
    else:
        icon = ":information_source:"

    log_preview = f"```{full_log[:300]}```" if full_log else ""

    message = {
        "text": f"{icon} *Wazuh Alert*",
        "attachments": [
            {
                "color": "danger" if rule_level >= 12 else ("warning" if rule_level >= 7 else "good"),
                "fields": [
                    {"title": "Rule", "value": f"{rule_id} - {rule_desc}", "short": False},
                    {"title": "Level", "value": str(rule_level), "short": True},
                    {"title": "Agent", "value": agent_name, "short": True},
                    {"title": "TheHive ID", "value": str(thehive_id or "pending"), "short": True},
                ],
                "footer": "SOC Pipeline",
                "ts": int(datetime.now().timestamp()),
            }
        ],
    }
    if log_preview:
        message["attachments"][0]["fields"].append(
            {"title": "Full Log", "value": log_preview, "short": False}
        )

    data = json.dumps(message).encode("utf-8")
    try:
        req = urllib.request.Request(
            SLACK_WEBHOOK,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return True
    except Exception as e:
        print(f"custom-thehive: Slack notification failed: {e}", file=sys.stderr)
        return False


def send_to_thehive(alert, hook_url=None, auth_user=None, auth_pass=None):
    if hook_url:
        url = hook_url
    else:
        url = "http://127.0.0.1:9000/api/v1/alert"
    if auth_user is None:
        auth_user = "admin@thehive.local"
    if auth_pass is None:
        auth_pass = "CHANGE_ME"

    auth_str = base64.b64encode(f"{auth_user}:{auth_pass}".encode()).decode()
    data = json.dumps(alert).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Basic {auth_str}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp_data = resp.read().decode()
            return True, json.loads(resp_data)
    except urllib.error.HTTPError as e:
        err_body = e.read().decode() if e.fp else str(e)
        return False, {"code": e.code, "body": err_body}
    except Exception as e:
        return False, {"error": str(e)}


def main():
    if len(sys.argv) < 2:
        print("custom-thehive: ERROR - No alert file path provided", file=sys.stderr)
        sys.exit(1)

    alert_file = sys.argv[1]

    try:
        with open(alert_file, "r") as f:
            wazuh_alert = json.load(f)
    except Exception as e:
        print(f"custom-thehive: ERROR - Failed to read alert file: {e}", file=sys.stderr)
        sys.exit(1)

    alert = create_thehive_alert(wazuh_alert)
    success, result = send_to_thehive(alert)

    if success:
        thehive_id = result.get("_id", "?")
        print(f"custom-thehive: Alert sent to TheHive (id={thehive_id})")
        send_to_slack(wazuh_alert, thehive_id)
    else:
        print(f"custom-thehive: ERROR - {result}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

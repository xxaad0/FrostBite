import json
import sqlite3

conn = sqlite3.connect("data/frostbite.db")

our_rules = ["100101", "100102", "100103", "100104", "100105"]
added = 0

with open("data/wazuh-alerts.json") as file:
    for line in file:
        alert = json.loads(line)
        rule = alert.get("rule", {})

        # Only interested in the rules we've defined  
        if str(rule.get("id")) not in our_rules:
            continue

        agent = alert.get("agent", {})
        system = alert.get("data", {}).get("win", {}).get("system", {})

        #  <manager name>: <alert ID> is unique for each alert generated 
        source_key = alert["manager"]["name"] + ":" + alert["id"]

        cursor = conn.execute("""
            INSERT INTO alerts (
                source_key, timestamp, agent_id, agent_name,
                rule_id, rule_level, description, event_id,
                computer, mitre_ids, raw_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(source_key) DO NOTHING
        """, (
            source_key,
            alert["timestamp"],
            agent["id"],
            agent["name"],
            str(rule["id"]),
            rule["level"],
            rule["description"],
            system.get("eventID"),
            system.get("computer"),
            json.dumps(rule.get("mitre", {}).get("id", [])),
            line.strip()
        ))

        added += cursor.rowcount

conn.commit()
conn.close()

print("Imported", added, "alerts")  

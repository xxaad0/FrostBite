import sqlite3

conn = sqlite3.connect("data/frostbite.db")

# check for link between tables.
conn.execute("PRAGMA foreign_keys = ON")

#  imported Wazuh alerts.
conn.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY,
        source_key TEXT NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        agent_name TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        rule_level INTEGER NOT NULL,
        description TEXT NOT NULL,
        event_id TEXT,
        computer TEXT,
        mitre_ids TEXT NOT NULL DEFAULT '[]',
        raw_json TEXT NOT NULL,
        imported_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
""")

# incidents created from alerts.
conn.execute("""
    CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY,
        alert_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'New'
            CHECK (status IN ('New', 'Investigating', 'Closed')),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (alert_id) REFERENCES alerts(id)
    )
""")

# investigation notes, status changes.
conn.execute("""
    CREATE TABLE IF NOT EXISTS incident_notes (
        id INTEGER PRIMARY KEY,
        incident_id INTEGER NOT NULL,
        note TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (incident_id) REFERENCES incidents(id)
    )
""")

conn.commit()

# Show the tables
tables = conn.execute("""
    SELECT name
    FROM sqlite_master
    WHERE type = 'table'
    ORDER BY name
""").fetchall()

for table in tables:
    print(table[0])

conn.close()

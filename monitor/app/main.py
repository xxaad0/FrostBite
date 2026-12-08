import json
import sqlite3

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from ai_assistant import explain_alert

app = FastAPI()
templates = Jinja2Templates(directory="templates")


def get_connection():
    conn = sqlite3.connect("data/frostbite.db")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@app.get("/api/alerts")
def get_alerts(
    rule_id: str = "",
    min_level: int = 0,
    search: str = ""
):
    conn = get_connection()

    query = """
        SELECT id, timestamp, agent_name, rule_id,
               rule_level, description
        FROM alerts
        WHERE rule_level >= ?
    """
    values = [min_level]

    if rule_id:
        query += " AND rule_id = ?"
        values.append(rule_id)

    if search:
        query += " AND (description LIKE ? OR agent_name LIKE ?)"
        values.append("%" + search + "%")
        values.append("%" + search + "%")

    query += " ORDER BY timestamp DESC"

    rows = conn.execute(query, values).fetchall()
    conn.close()

    return [dict(row) for row in rows]


@app.get("/")
def home(
    request: Request,
    rule_id: str = "",
    min_level: int = 0,
    search: str = ""
):
    alerts = get_alerts(rule_id, min_level, search)

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "alerts": alerts,
            "rule_id": rule_id,
            "min_level": min_level,
            "search": search
        }
    )


@app.get("/alerts/{alert_id}")
def alert_details(request: Request, alert_id: int):
    conn = get_connection()

    row = conn.execute(
        "SELECT * FROM alerts WHERE id = ?",
        (alert_id,)
    ).fetchone()

    conn.close()

    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    alert = dict(row)
    mitre_ids = json.loads(alert["mitre_ids"])
    raw_json = json.dumps(json.loads(alert["raw_json"]), indent=4)

    return templates.TemplateResponse(
        request=request,
        name="alert_details.html",
        context={
            "alert": alert,
            "mitre_ids": mitre_ids,
            "raw_json": raw_json
        }
    )


@app.post("/alerts/{alert_id}/incidents")
def create_incident(alert_id: int):
    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        alert = conn.execute(
            "SELECT * FROM alerts WHERE id = ?",
            (alert_id,)
        ).fetchone()

        if alert is None:
            raise HTTPException(status_code=404, detail="Alert not found")

        existing = conn.execute(
            "SELECT id FROM incidents WHERE alert_id = ? ORDER BY id",
            (alert_id,)
        ).fetchone()

        if existing:
            incident_id = existing["id"]
        else:
            title = (
                "Rule " + alert["rule_id"]
                + " - " + alert["agent_name"]
            )

            cursor = conn.execute("""
                INSERT INTO incidents (alert_id, title)
                VALUES (?, ?)
            """, (alert_id, title))

            incident_id = cursor.lastrowid

            conn.execute("""
                INSERT INTO incident_notes (incident_id, note)
                VALUES (?, ?)
            """, (
                incident_id,
                "Incident created from alert " + str(alert_id)
                + ". Status: New."
            ))

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    return RedirectResponse(
        url=f"/incidents/{incident_id}",
        status_code=303
    )


@app.get("/incidents/{incident_id}")
def incident_details(request: Request, incident_id: int):
    conn = get_connection()

    incident = conn.execute(
        "SELECT * FROM incidents WHERE id = ?",
        (incident_id,)
    ).fetchone()

    if incident is None:
        conn.close()
        raise HTTPException(status_code=404, detail="Incident not found")

    notes = conn.execute("""
        SELECT note, created_at
        FROM incident_notes
        WHERE incident_id = ?
        ORDER BY created_at, id
    """, (incident_id,)).fetchall()

    conn.close()

    return templates.TemplateResponse(
        request=request,
        name="incident_details.html",
        context={
            "incident": dict(incident),
            "notes": [dict(note) for note in notes]
        }
    )


@app.post("/incidents/{incident_id}/update")
def update_incident(
    incident_id: int,
    status: str = Form(...),
    note: str = Form("")
):
    allowed_statuses = ["New", "Investigating", "Closed"]

    if status not in allowed_statuses:
        raise HTTPException(status_code=400, detail="Invalid status")

    note = note.strip()

    if len(note) > 5000:
        raise HTTPException(
            status_code=400,
            detail="Note must be 5000 characters or fewer"
        )

    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        incident = conn.execute(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,)
        ).fetchone()

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found"
            )

        old_status = incident["status"]

        if status != old_status:
            conn.execute("""
                INSERT INTO incident_notes (incident_id, note)
                VALUES (?, ?)
            """, (
                incident_id,
                f"Status changed from {old_status} to {status}."
            ))

        if note:
            conn.execute("""
                INSERT INTO incident_notes (incident_id, note)
                VALUES (?, ?)
            """, (incident_id, note))

        if status != old_status or note:
            conn.execute("""
                UPDATE incidents
                SET status = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            """, (status, incident_id))

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    return RedirectResponse(
        url=f"/incidents/{incident_id}",
        status_code=303
    )

@app.get("/incidents")
def incidents_list(request: Request):
    conn = get_connection()

    rows = conn.execute("""
        SELECT id, alert_id, title, status, created_at, updated_at
        FROM incidents
        ORDER BY updated_at DESC, id DESC
    """).fetchall()

    conn.close()

    return templates.TemplateResponse(
        request=request,
        name="incidents.html",
        context={
            "incidents": [dict(row) for row in rows]
        }
    )

@app.post("/alerts/{alert_id}/explain")
def explain_alert_page(request: Request, alert_id: int):
    conn = get_connection()

    row = conn.execute(
        "SELECT * FROM alerts WHERE id = ?",
        (alert_id,)
    ).fetchone()

    conn.close()

    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    alert = dict(row)
    ai_explanation = explain_alert(alert)
    mitre_ids = json.loads(alert["mitre_ids"])
    raw_json = json.dumps(json.loads(alert["raw_json"]), indent=4)

    return templates.TemplateResponse(
        request=request,
        name="alert_details.html",
        context={
            "alert": alert,
            "mitre_ids": mitre_ids,
            "raw_json": raw_json,
            "ai_explanation": ai_explanation
        }
    )

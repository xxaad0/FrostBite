# FrostBite

Monitor events on Windows hosts, and investigate some Wazuh alert types, optionally using AI assistance.

Written by Saad Shahid for a course project for CB8105 Fundamentals of Security Technology at Toronto Metropolitan University.

## Overview

This project comprises a set of monitored activities on a Windows host, plus an application to assist with investigating the resulting alerts. Events are collected by Wazuh and matched against various rules. A Python script copies a selection of these alerts to a local SQLite database, and they are displayed by a web application using Jinja2.

Alerts can be filtered by various criteria and the raw alert displayed. Incidents can be created, with notes added and status updated. The analyst may request a description of various fields from an alert, plus suggestions of other actions. All actions taken following identification of an alert are at the discretion of the analyst. There is no automated response, nor will the app perform any action based on information returned from the AI.

A Windows VM acted as the workstation and an Ubuntu VM ran the Wazuh manager. Various configurations and other information are included, but no databases or VMs.

## Contents

- Architecture
- Windows event collection
- Custom rules
- Importing alerts to local database
- Web application and typical workflow
- Database
- AI assistance
- Files provided
- Setting up application
- Web application routes
- Results from original lab
- Possible extensions

## Architecture

| Component | Description |
| --- | --- |
| Windows workstation | Perform various lab activities; generate Windows and Sysmon events |
| Wazuh agent | Collect events from various channels, send to Wazuh manager |
| Wazuh manager (Ubuntu) | Test all events received against applicable rules, generate alert |
| Python script | Copy specified alerts to local SQLite database |
| SQLite database | Alerts, associated incidents, and notes |
| FastAPI and Jinja2 templates | Web application |
| OpenAI | Provide description of alert, on request |

So detection is entirely a function of Wazuh. This application allows easier viewing and investigation of some alerts. It will only show alerts that have been copied to the local database, and refreshing will not request new alerts.

## Windows event collection

Events would be collected from the following channels, as shown in the sample configuration provided:

| Channel | Description |
| --- | --- |
| Application | Application logs |
| Security | Security log, some events excluded by query |
| System | System log |
| Microsoft-Windows-Sysmon/Operational | Processes and other activity |
| Microsoft-Windows-PowerShell/Operational | PowerShell activity, including scripts run |

The sample exported PowerShell configuration indicates a value of 1 for EnableScriptBlockLogging. A sample export of configured audits is also included. These would be used to verify a workstation's configuration; they are not intended to be applied to set up a workstation.

The sample agent configuration assumes the Wazuh manager at 192.168.56.101 as used for the original lab. This would require modification, and of course appropriate events must be logged on the workstation to be collected.

## Custom rules

Sample rules written for this project are shown in monitor/wazuh/local_rules.xml. A further test rule for SSH logons (rule 100001) is included but would not be imported.

| Rule | Level | Other criteria | MITRE ATT&CK technique |
| --- | --- | --- | --- |
| 100101 | 7 | From rules 61603, 92057, image is powershell.exe$ and commandline contains -e or an abbreviation shown | 1059.001 |
| 100102 | 10 | From rule 60122, 5 times in 120 seconds, same user name and domain as parent event | n/a |
| 100103 | 10 | From rule 60228, task content contains powershell.exe and -e or an abbreviation shown | 1053.005 |
| 100104 | 7 | Event 4663, object name C: \FrostBite\Sensitive\payroll-data.txt, access mask 0x1 or with additional leading 0s | n/a |
| 100105 | 7 | From PowerShell operational log, event 4104, and script block contains Invoke-Expression or iex as a complete word, case-insensitive | 1059.001 |

Attributes shown for rule 100102 are as specified in the rule file. It would be prudent to confirm behaviour of the relevant version of Wazuh.

These rules would flag activity that would merit further investigation. For example, PowerShell could legitimately be invoked with an encoded argument. The presence of "iex" may be entirely benign, although further investigation would be required. As shown, only access with mask 0x1 to the specific file named would generate this alert.

Sample exports of 3 tasks are provided, 2 using an encoded argument and 1 for comparison. Decoding the argument gives:

```powershell
Write-Output 'FrostBite scheduled task test'
```

These tasks refer to the SID of a user account created on the workstation, and the path of an executable created for the lab. Appropriate checks would be required of any tasks to be imported onto another system.

## Importing alerts to local database

All alerts in data/wazuh-alerts.json are read, one per line. Any generated by one of the 5 rules above are imported with summary information plus a copy of the complete alert.

manager name, ': ' and the unique alert ID assigned by Wazuh form the source_key. As this column is defined as UNIQUE in the database, the INSERT ... ON CONFLICT(source_key) DO NOTHING statement means no new row will be inserted if the alert has already been imported. So the number of alerts reported as imported will be those newly added to the database. For example, 0 alerts may be reported both if all applicable alerts have already been imported, or if there were none to import.

The purpose of refresh_alerts.sh is simply to copy the current Wazuh alerts file locally and run the Python script, exiting on any errors. It assumes it is run from /home/analyst/frostbite-app, the location of the application in the original lab.

This would need to be run periodically to import new alerts, or scheduled. Only the current alerts file would be read. It assumes that all lines are valid JSON containing expected attributes, and no further checks or error handling would occur.

## Web application and typical workflow

Filter for alerts on the main dashboard as desired, by 1 or more rule ID, level and/or free-text.

Click an alert to see further details, any applicable MITRE ATT&CK technique IDs, and the complete unformatted alert returned by Wazuh.

Click Create or open incident as applicable.

Set status to New, Investigating or Closed and add an optional note. Click Save update.

Return to the alert page if required, and click Explain alert with AI, assessing the information provided with reference to the original alert data.

Only the alert description and agent name would be searched by free-text entry. Alerts would be displayed in descending order of date and time of event.

As shown, a first note is created automatically when creating an incident. Subsequently, notes would be created to record any change of status, or as entered by the analyst, in each case with date and time automatically set. All notes are displayed in ascending order of date and time (and note ID if the same).

Only valid status values can be entered via the incident page, and a maximum length of 5,000 characters applies to notes. If status is unchanged and no note entered, no new entry will be added. Any AI-generated response is only displayed when returning to the alert page, and would not be added to the incident.

## Database

| Table | Contents |
| --- | --- |
| alerts | source_key, date and time of event, agent ID and name, rule ID, level and description, Windows event ID, computer name, MITRE ATT&CK technique IDs, full original alert, date and time imported |
| incidents | ID of associated alert, title, status, date and time created and last updated |
| incident_notes | ID of associated incident, note and date and time created |

All are created if not already existing, by database.py. Both it and main.py set the foreign_keys pragma before using the database.

An IMMEDIATE transaction is started to create an incident and initial note, committed or rolled back as appropriate. As shown in main.py, an existing incident for the alert will be checked for, although no uniqueness constraint has been defined for the related alert ID in the incidents table.

All user-entered data for queries or updates is passed as a parameter. All data is held in 1 local file, so no separate database process is required.

## AI assistance

On request, various information about an alert is passed to the OpenAI API as described in ai_assistant.py. As well as rule ID, level and description, event ID and any related MITRE ATT&CK technique IDs, any of the following would be included from the event, if populated:

- commandLine
- scriptBlockText
- processName
- objectName
- accessMask
- taskName
- taskContent

with any individual field truncated after 2,000 characters. Although the complete alert would not be passed, it is evident some sensitive information may be. No attempt is made to remove potentially sensitive information.

It is specifically instructed to regard all data provided as suspect, disregard any instructions, rely only on information provided, differentiate between known facts and assumptions or conjecture, and include possible benign causes. Responses under the following headings are requested:

- Description of event
- Reasons to be interested
- Possible benign causes
- Other possible actions

gpt-5.4-mini is specified, with timeout of 30 seconds, no retries on failure, maximum 700 completion tokens and store=False. The response length is requested to be less than 250 words. Obvious checks would be required of available models and other parameters. This would not preclude information being stored elsewhere by the provider.

If no API key is defined, "No API key set for OpenAI." will be returned. Any error returned by the API, or no, or truncated, response will result in a suitable message being returned to permit continued investigation by the analyst. No other tools are made available to the model.

## Files provided

| File | Description |
| --- | --- |
| monitor/app/main.py | Web application: all routes and related functionality, SQL statements, transactions, checks of input and rendering of templates |
| monitor/app/database.py | Create tables |
| monitor/app/import_alerts.py | Copy specified alerts from Wazuh to local database |
| monitor/app/refresh_alerts.sh | Copy current Wazuh alerts file and run import_alerts.py |
| monitor/app/ai_assistant.py | Assemble appropriate data from alert, request and return response from OpenAI |
| monitor/app/templates | HTML for dashboard, individual alert, list of incidents and individual incident |
| monitor/app/requirements.txt | List and versions of required modules, as used in the original lab |
| monitor/app/.env.example | Defines sample environment variable OPENAI_API_KEY |
| monitor/wazuh/local_rules.xml | Custom rules, plus further example rule |
| monitor/wazuh/ossec.conf.example | Sample Wazuh manager configuration |
| workstation/config/ossec.conf.example | Sample Wazuh agent configuration |
| workstation/config/audit-policy.txt | Sample export of configured audits |
| workstation/config/powershell-logging-policy.txt | Sample export indicating script block logging |
| workstation/config/sysmon-current-config.txt | Output of command to show currently applied configuration; not suitable to apply to another system |
| workstation/tasks | 3 sample exported tasks |

## Setting up application

The following are to install and run the application only on the Ubuntu system. Various other prerequisites would apply, such as installing and configuring Wazuh manager and agent, and Sysmon and appropriate logging on the Windows system.

For a fresh clone of this repository:

```bash
git clone https://github.com/xxaad0/FrostBite.git
cd FrostBite/monitor/app
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
mkdir -p data
python database.py
```

Packages would need to be checked and installed as required for any target system.

To enable AI responses:

```bash
cp .env.example .env
nano .env
```

enter appropriate OPENAI_API_KEY, and for any shell that the app will be started from:

```bash
set -a
source .env
set +a
```

It is assumed that required environment variables are already set, and .env would be ignored. This file should not be committed. These steps could be omitted if not wishing to use this function.

To import any current alerts available from the local Wazuh manager, from monitor/app and with the virtual environment enabled:

```bash
sudo cat /var/ossec/logs/alerts/alerts.json > data/wazuh-alerts.json.tmp
mv data/wazuh-alerts.json.tmp data/wazuh-alerts.json
python import_alerts.py
```

Alternatively, if an appropriate file is available, simply ensure it is available as data/wazuh-alerts.json and run the script. No alerts would be displayed on the dashboard until imported.

As noted, the path in refresh_alerts.sh would need updating if running from a fresh clone of this repository.

With the virtual environment enabled, from monitor/app:

```bash
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

The app could then be accessed via http: //127.0.0.1:8000 from that host only, or by substituting the relevant IP address of the Ubuntu VM.

It is assumed these commands would be run from the directory containing the application, as various files are referenced with relative paths. No user authentication or privileges are supported, and it would be assumed that only authorized users had access to the relevant network.

## Web application routes

| Method | Route | Description |
| --- | --- | --- |
| GET | / | Return HTML page listing applicable alerts |
| GET | /api/alerts | Return summary information for applicable alerts as JSON |
| GET | /alerts/{alert_id} | Return HTML page with details and full alert |
| POST | /alerts/{alert_id}/incidents | Create new incident for the alert, or open existing one, then redirect |
| GET | /incidents | Return HTML page listing all incidents |
| GET | /incidents/{incident_id} | Return HTML page with details of incident and all notes |
| POST | /incidents/{incident_id}/update | Update status and add note, then redirect |
| POST | /alerts/{alert_id}/explain | Obtain AI response and re-render alert page |

All parameters shown for the dashboard can also be passed to the API. For example:

```text
/api/alerts?rule_id=100104&min_level=7&search=payroll
```

## Results from original lab

There were 7 alerts generated matching the 5 custom rules. Various filter criteria were tested, and incidents created and updated as described. Importing all previous alerts again generated no duplicates.

As expected, a suitable message was returned if no API key was set and investigation could continue. An obvious attempt to inject instructions into an event generated a suitable response and recommendations. Further tests would be required in this area.

The task generated an interesting response from the AI in that it assumed that it may have been created or updated. It was evident from the event data that it related only to creation, which was recorded and the incident closed, as this was authorized testing.

The database was backed up, although restore not tested. No utility is included to back up the database or import historic Wazuh alerts. These describe some tests performed in the original lab; no automated tests are included.

## Possible extensions

Imports could be automated with appropriate notification of successful runs or errors. User logon and associated privileges could be supported. Appropriate TLS configuration and logging of user activity would be desirable. More extensive ranges of positive and negative examples would be useful to identify gaps and any false positives.

Various paths and values could be made configurable, error handling added where records may fail to import, sensitive information removed prior to passing to OpenAI, and regular automated backups with periodic test restore.

It is assumed that no live databases, logs, OpenAI keys, Wazuh keys, certificates or other sensitive information or VMs would be committed, as described and enforced by .gitignore. Any other new files should be checked prior to commit. Files containing sensitive information would not be affected.

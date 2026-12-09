# FrostBite

Monitor events on Windows hosts, and investigate some Wazuh alert types, optionally using AI assistance.

Written by Saad Shahid for a CB8105 Fundamentals of Security Technology course project at Toronto Metropolitan University.

Full Report: https://docs.google.com/document/d/1oaxWSAHgWP2bbqFDvtJ6A_lXxlyP0d4m/edit?usp=sharing&ouid=112797552654633451731&rtpof=true&sd=true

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

### Virtual machine setup

There were 2 VMs running under VirtualBox: 1 Windows machine and 1 Ubuntu machine. All events of interest would be caused on the Windows machine. The Ubuntu machine would run Wazuh and FrostBite. As described above, both machines should have an interface attached to a common Host-Only network, to which the laptop running VirtualBox is also attached. In addition, both machines should have another interface configured for NAT, to allow downloads of various packages and other software. `hostname -I` will show the relevant IP address on Ubuntu, and `ipconfig` on Windows. As described in this document, the host-only IP of the original Ubuntu VM was `192.168.56.101`, and this should be replaced appropriately throughout.

### Wazuh manager configuration

Follow the relevant documentation to install Wazuh on Ubuntu. With Wazuh installed and running, take a backup copy of `/var/ossec/etc/rules/local_rules.xml` and add all 5 rules in `monitor/wazuh/local_rules.xml`. Any other rules already configured locally should be retained, being mindful of possible clashes of rule numbers. Rule `100001`, the example SSH rule, is not needed. There are changes to be made to `ossec.conf`; use `monitor/wazuh/ossec.conf.example` as a guide to these changes, but it would not normally be appropriate to simply overwrite the current file. Check that the new configuration is correct before restarting Wazuh.

### Windows agent and logging configuration

Install the Wazuh agent on the Windows machine and set it up to point to the host-only IP of the Ubuntu machine. Complete the enrolment procedure, and ensure that the agent is shown as Connected. As for the previous section, use `workstation/config/ossec.conf.example` as a guide for changes to be made to `C: \Program Files (x86)\ossec-agent\ossec.conf`, to collect the relevant logs. At minimum, these will be Application, Security, System, Sysmon Operational and PowerShell Operational. Once amended, restart the Wazuh agent.

Install Sysmon on the Windows machine, ensuring the service is running. `sysmon-current-config.txt` is simply an example dump of current Sysmon settings from the original build; it is not designed to be imported by Sysmon. PowerShell logging should be set to capture script text, to generate event `4104`. `powershell-logging-policy.txt` is an example of the relevant policy setting, but is not itself applied to the machine.

### Windows auditing configuration

As appropriate for the desired tests, set various other auditing options on Windows. For example, failed logons would require auditing to log failures of Logon Events, and new Scheduled Tasks would require success auditing of Other Object Access Events. To detect attempted access to a payroll file, create the file `C: \FrostBite\Sensitive\payroll-data.txt`, enable success auditing of File System objects, and set an audit on the file to record successful Read access by the required user or users. `audit-policy.txt` is simply a dump of the audit policy of the original Windows build, again for reference only.

### Application and database setup

Clone the required repository onto the Ubuntu machine, and cd to `FrostBite/monitor/app`. Create and activate a Python virtual environment and install required modules, as instructed. Create the `data` folder and run `database.py` to set up the required database tables. FrostBite can be run at this point, although no alerts would be displayed.

### Importing and refreshing alerts

On Windows, create appropriate events and check that at least one is detected by the relevant FrostBite rule and logged as an alert by Wazuh. Copy `/var/ossec/logs/alerts/alerts.json` to `data/wazuh-alerts.json` under the app folder and run `python import_alerts.py`, from within the virtual environment. `refresh_alerts.sh` does the same thing, but the first line of the script should be modified to cd to the correct location. That is set as `/home/analyst/frostbite-app`, the location used in the original build. This should be run each time further new alerts are to be read from Wazuh.

### Starting and accessing FrostBite

To run FrostBite and view it with a local web browser, from the relevant directory run

```bash
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Alternatively, to view it from a browser on the laptop, the host-only IP of the Ubuntu VM should be used instead of `127.0.0.1`, that is,

```bash
python -m uvicorn main:app --host 192.168.56.101 --port 8000
```

and browsed to http://192.168.56.101:8000. Ensure an appropriate firewall rule allows this if required. It is desirable to limit this access to the lab network only, as there is no log-on or other security functionality.

### Optional OpenAI configuration

If required, make a copy of `.env.example` as `.env` and insert an API key for OpenAI. With this file in the application directory and before running FrostBite, run `set -a; source .env; set +a`. Obvious care should be taken not to commit this file to Git. All other functionality of FrostBite will operate as normal if no API key is supplied; only attempts to elicit a description of an alert by AI will fail with an appropriate message.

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

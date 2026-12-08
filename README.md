# FrostBite

Collection of Windows events and triage of selected alerts, with a supporting AI chatbot.

Created by Saad Shahid as part of CB8105 Fundamentals of Security Technology, Toronto Metropolitan University.

## Description

Wazuh collects events from a Windows workstation, and a number of alerts are then imported into and presented by a custom Python web server. Information relating to these alerts can be added as part of an incident investigation. Optionally, a user may query an AI chatbot about aspects of an alert and take further action based on the output, although results should be checked against relevant events.

All components were deployed to and tested against a Windows workstation VM and an Ubuntu VM.

## High-level design

Sysmon and the Wazuh agent are installed on the Windows workstation. Several Event Log channels are sent to the Wazuh manager, installed on an Ubuntu VM.

A set of rules has been written to raise alerts on various target events. Scripts are run on the Ubuntu VM to add these alerts to a local SQLite database. The web server (FastAPI) and associated Jinja2 pages display the alerts.

Information relating to the investigation may be added under a corresponding incident. No automatic action, such as containment, would be taken based on OpenAI output.

## Rules

| ID | Description |
| --- | --- |
| 100101 | Use of encoded command |
| 100102 | Multiple failed logons |
| 100103 | Scheduled task running encoded command |
| 100104 | Access to target "payroll" file |
| 100105 | Use of Invoke-Expression (or alias) |

Each warrants further investigation, although it may be part of normal administration.

## Directories and files

- `monitor/app/`: Main application, scripts to initially populate and periodically update the alerts table, pages, list of required Python packages and sample environment variables file.
- `monitor/wazuh/`: Sample wazuh-manager.conf and rules.
- `workstation/config/`: Sample wazuh-agent.conf and exports of Event Log configuration, PowerShell transcript settings and current Sysmon configuration.
- `workstation/tasks/`: Exports of relevant scheduled tasks created for the lab.

Note that the .txt file of the current Sysmon configuration is only provided for reference and cannot be imported directly.

## Output

As described in the accompanying report, 7 alerts were generated and displayed on the dashboard, exercising each rule. Existing alerts were imported to a new database; subsequent refreshes did not create duplicates, and alerts could be filtered appropriately. Details could be added to the associated incident.

Other functions of the application would continue as normal if no valid OpenAI key was provided. In response to a simple attack, the AI provided an appropriate multi-part answer to questions about an event and ignored the injected instructions.

In relation to one of the scheduled tasks, the response indicated that the task may have been created or updated; the relevant events (4698) only showed creation. This was noted in the appropriate incident, which was closed, as expected as part of the lab.

The SQLite database could be backed up to a file. Further testing to restore from this backup would be desirable.

## Other considerations

All relevant configuration files are included for reference, although many settings, such as file paths and IP addresses, will be specific to this implementation.

As required Python packages may vary, these are included in `monitor/app/requirements.txt`. Only the single optional OpenAI key variable is included in `.env.example`; any others required should be added to a `.env` file, which should be added to `.gitignore`.

The initial database created, the file path of input alerts, and several other local file paths will need to be checked in `database.py`, `import_alerts.py` and `refresh_alerts.sh`.

As expected, the exported tasks refer to local accounts and would need amendment for deployment elsewhere.

## Further development

This has been implemented purely as a lab. It would be desirable to add logon authentication and HTTPS. Alerts could presumably be retrieved directly from Wazuh, rather than from files, and the backup tested. More rules could be added, and the quality of AI responses assessed more broadly.

No databases, events, OpenAI key, Wazuh registration key, private keys, VMs, etc., have been included.

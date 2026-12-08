#!/bin/bash
set -e

cd /home/analyst/frostbite-app

sudo cat /var/ossec/logs/alerts/alerts.json > data/wazuh-alerts.json.tmp
mv data/wazuh-alerts.json.tmp data/wazuh-alerts.json

.venv/bin/python import_alerts.py

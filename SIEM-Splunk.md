Either a Universal Forwarder monitors the files, or an SC4S / HEC / TCP input receives syslog.
Install the matching add-ons so sourcetypes are parsed and CIM-mapped:

| Source | Add-on (Splunkbase) | Publisher |
|---|---|---|
| FortiGate | Fortinet FortiGate Add-On for Splunk | Fortinet |
| Linux auth.log, audit.log | Splunk Add-on for Unix and Linux | Splunk |
| Squid | Splunk Add-on for Squid Proxy (archived: download it and install it manually) | Splunk |
| NGINX | Splunk Add-on for NGINX | Splunk |
| Windows event logs | Splunk Add-on for Microsoft Windows | Splunk |
| Sysmon | Splunk Add-on for Sysmon | Splunk |
| Suricata | [CCX Add-on for Suricata](https://splunkbase.splunk.com/app/6994) | CyberCX (community) |
| AWS CloudTrail | Splunk Add-on for AWS | Splunk |
| GCP audit logs | Splunk Add-on for Google Cloud Platform | Splunk |
| Azure Activity, Entra sign-in and audit | Splunk Add-on for Microsoft Cloud Services | Splunk |
| Microsoft 365 | Splunk Add-on for Microsoft Office 365 | Splunk |

Notes:
- **Suricata:** no Splunk-built add-on exists. The CCX add-on expects the `suricata` sourcetype with
  raw EVE JSON, which is what the input below sends. Its listing mentions syslog ingestion, but the
  event body is the same JSON as in `eve.json`. Splunk's own
  [Security Content](https://research.splunk.com/sources/64b245d4-a4d1-4865-a718-c83d3b939f2e/) uses it.

## Universal Forwarder: `inputs.conf`

```ini
# Replace /opt/log-generator with your clone path
[monitor:///opt/log-generator/output/logs/fortigate/fortigate.log]
sourcetype = fortigate_log
index = lab

[monitor:///opt/log-generator/output/logs/linux/auth.log]
sourcetype = linux_secure
index = lab

[monitor:///opt/log-generator/output/logs/linux/audit.log]
sourcetype = linux:audit
index = lab

[monitor:///opt/log-generator/output/logs/squid/access.log]
sourcetype = squid:access
index = lab

[monitor:///opt/log-generator/output/logs/nginx/access.log]
sourcetype = nginx:plus:access
index = lab

# Windows XML: same sourcetype/source as the Windows UF would produce with renderXml=true
[monitor:///opt/log-generator/output/logs/windows/security.xml.log]
sourcetype = XmlWinEventLog
source = XmlWinEventLog:Security
index = lab

[monitor:///opt/log-generator/output/logs/windows/sysmon.xml.log]
sourcetype = XmlWinEventLog
source = XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
index = lab

[monitor:///opt/log-generator/output/logs/windows/powershell.xml.log]
sourcetype = XmlWinEventLog
source = XmlWinEventLog:Microsoft-Windows-PowerShell/Operational
index = lab

[monitor:///opt/log-generator/output/logs/windows/system.xml.log]
sourcetype = XmlWinEventLog
source = XmlWinEventLog:System
index = lab

[monitor:///opt/log-generator/output/suricata/eve.json]
sourcetype = suricata
index = lab

# Cloud sources: one JSON record per line (as the add-ons' API inputs index them)
[monitor:///opt/log-generator/output/logs/cloud/aws/cloudtrail.json]
sourcetype = aws:cloudtrail
index = lab

[monitor:///opt/log-generator/output/logs/cloud/gcp/audit.json]
sourcetype = google:gcp:pubsub:message
index = lab

[monitor:///opt/log-generator/output/logs/cloud/azure/activity.json]
sourcetype = azure:monitor:activity
index = lab

[monitor:///opt/log-generator/output/logs/cloud/azure/signin.json]
sourcetype = azure:monitor:aad
index = lab

[monitor:///opt/log-generator/output/logs/cloud/azure/audit.json]
sourcetype = azure:monitor:aad
index = lab

[monitor:///opt/log-generator/output/logs/cloud/m365/audit.json]
sourcetype = o365:management:activity
index = lab
```

Sourcetype names differ between add-on versions; check each add-on's documentation. The cloud
sourcetypes rely on `KV_MODE = json` (set by the add-ons); timestamps are extracted from `eventTime`,
`timestamp`, `time` and `CreationTime`. The Windows XML
is the format Splunk's Windows add-on and the Splunk attack_data datasets use. Security Content /
ESCU detections built on `XmlWinEventLog` work unchanged.

## Syslog instead of files

[SC4S](https://splunk.github.io/splunk-connect-for-syslog/) identifies FortiGate, Squid and Linux by
content on its default port. Set `SYSLOG_HOST` to SC4S, point every `SYSLOG_PORT_*` to 514, and
keep Windows on files (or a dedicated TCP input with `sourcetype=XmlWinEventLog`, since SC4S does not
handle raw Windows XML).


See also: [Sending to a SIEM](Sending-to-a-SIEM).

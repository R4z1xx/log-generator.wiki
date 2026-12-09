Pick one of two paths, or use both:

1. **Files.** Point Elastic Agent, a Splunk UF, Filebeat, Vector or NXLog at `./output/logs/**`,
   and `./output/suricata/eve.json`. This is the most faithful path: it is exactly how auth.log and
   Suricata are collected in production.
2. **Syslog.** Set `SYSLOG_ENABLED=true`, `SYSLOG_HOST` and the per-type ports in `.env`. Each log type
   goes to its own port, which matches the one-listener-per-integration layout of Elastic Agent and
   most forwarders. TCP uses newline framing by default (`framing: octet` for RFC 6587). Set
   `protocol: tls` with `ca_file` for TLS.

Per-SIEM guides:
[Elastic](SIEM-Elastic) · [Splunk](SIEM-Splunk) · [Sekoia.io](SIEM-Sekoia)

## Syslog ports

| Port | Sources | Format |
|---|---|---|
| 5514 | `fortigate` | FortiOS key=value |
| 5515 | `linux_auth` | RFC 3164, auth.log lines |
| 5516 | `squid` | access.log |
| 5517 | `nginx` | combined access log |
| 5518 | `windows_*` | raw Event XML per line (`SYSLOG_WINDOWS_FORMAT=rfc5424` to add a header) |
| 5519 | `aws_cloudtrail` | RFC 5424 + JSON record |
| 5520 | `gcp_audit` | RFC 5424 + JSON record |
| 5521 | `azure_activity` | RFC 5424 + JSON record |
| 5522 | `entra_signin` | RFC 5424 + JSON record |
| 5523 | `m365_audit` | RFC 5424 + JSON record |
| 5524 | `linux_auditd` | RFC 3164 as audisp-syslog sends it (`local6`, `audispd`) |
| 5525 | `entra_audit` | RFC 5424 + JSON record |

`SYSLOG_CLOUD_FORMAT=body` sends the bare JSON record per line on the cloud ports.


## Windows events

There is no real Windows host, so there is no `.evtx` and no Event Log API. Windows events are
**one-line Event XML** (the XML Windows renders, as WEF, NXLog and Splunk's `XmlWinEventLog` carry it)
or, with `LOGGEN_WINDOWS_FORMAT=json`, **NXLog-style flat JSON**.

* **Splunk** parses the XML natively (`XmlWinEventLog` with the Windows and Sysmon TAs).
* **Elastic.** The Windows integration reads the Event Log API, so it **cannot** ingest these files
  as-is. Use a Custom Logs or Custom TCP input with the Beats `decode_xml_wineventlog` processor
  (it produces the same `winlog.*` fields as Winlogbeat). See the Elastic guide.
* **Sekoia and other NXLog-based intakes.** Use the JSON format.

If you need the native agent path, run a small Windows VM with Winlogbeat or Elastic Agent and forward
the replayed data there instead.

## Cloud logs

In production these logs arrive through provider APIs: CloudTrail from S3 (SQS notifications), GCP
audit logs from a Pub/Sub sink, Azure Activity and Entra sign-ins from Event Hub, M365 from the
Management Activity API. Each of those transports carries a batch (`{"Records": [...]}`, `{"records": [...]}`,
a JSON array...) that the collector splits into single records before parsing. loggen writes **one
native record per line**, which is exactly what the SIEM parser sees after that split, so field names,
nesting and value formats are the real ones.

The difference is only the transport. Use the file path (or syslog, ports 5519-5523 and 5525) with:

* **Elastic.** Install the AWS, GCP, Azure Logs and Microsoft 365 integrations' assets, then ingest the
  files with Custom Logs (Filestream) using the integration's dataset name (`aws.cloudtrail`,
  `gcp.audit`, `azure.activitylogs`, `azure.signinlogs`, `azure.auditlogs`, `o365.audit`), so its index template and
  ingest pipeline apply. See the [Elastic guide](SIEM-Elastic#cloud-sources).
* **Splunk.** Monitor the files with the add-ons' sourcetypes (`aws:cloudtrail`, `google:gcp:pubsub:message`,
  `azure:monitor:activity`, `azure:monitor:aad`, `o365:management:activity`).
* **Sekoia.io.** One intake per technology; forward each file or port with its intake key.

The cloud estate (account IDs, project numbers, tenant/subscription/object GUIDs, buckets, VMs,
service accounts/principals) is derived from the inventory seed and the company identity: stable for
an instance, new with a new company. Users authenticate with their AD identity (`<sam>@<email_domain>`)
everywhere: Entra sign-ins, AWS IAM Identity Center sessions, GCP and Azure callers, M365 records.
Office NAT and home IPs geolocate to the company country with consumer-ISP ASNs; attacker IPs come
from hosting providers in the scenario's country, so location and ASN based detections behave.

To reach a real cloud-native pipeline (S3/SQS, Pub/Sub, Event Hub), ship the files with a forwarder
that writes to that service (Vector, Fluent Bit or Logstash have outputs for all of them).

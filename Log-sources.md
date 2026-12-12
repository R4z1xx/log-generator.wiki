| Source (`templates/…`) | Format | Baseline | Default file | Default syslog port |
|---|---|---|---|---|
| `fortigate` | FortiOS 7.x key=value (`<PRI>date=… time=… devname=…`) | traffic fwd/internal/inbound-deny, DNS filter, web filter, SSL-VPN, admin login | `fortigate/fortigate.log` | 5514 |
| `linux_auth` | `/var/log/auth.log` (sshd, sudo, CRON, useradd; Ubuntu 24.04 RFC 3339 timestamps, `file_format: line` for the old `Mmm dd` style) | admin SSH, sudo, cron, Internet SSH noise on the bastion | `linux/auth.log` | 5515 |
| `linux_auditd` | `/var/log/audit/audit.log` (auditd 3.1 ENRICHED with `name_format = hostname`, so lines start with `node=<host>`; Ubuntu 24.04; execve rule for auid>=1000, sudoers/sshd_config watches, PAM/sshd/sudo/cron/systemd/shadow user records; syslog = audisp-syslog, `local6`, ident `audispd`) | admin SSH sessions with commands and sudo, cron sessions, systemd timer units, Internet SSH failures on the bastion | `linux/audit.log` | 5524 |
| `nginx` | combined access log | public website visitors and bots | `nginx/access.log` | 5517 |
| `windows_security` | Event XML, one per line | 4624/4672, 4634, 4768, 4769, 4771, 4776, 4688, 4625, 4648; AD auditing on the DCs: 4662 (DC-to-DC replication), 5136 (user attribute edits, GPO versions; 5137/5141 for scenarios), 4724/4725/4726 + 4738 (helpdesk resets and offboarding); 5140/5145 file shares (SYSVOL GPO reads, NETLOGON, FS01 department shares, IPC$ pipes) | `windows/security.xml.log` | 5518 |
| `windows_sysmon` | Event XML | Sysmon 1, 3, 11, 22, and registry 12 (DeleteKey/DeleteValue) and 13 (SetValue) filtered like sysmon-modular: service start types, updater Run keys and scheduled tasks, NetworkList profiles, Explorer RecentDocs | `windows/sysmon.xml.log` | 5518 |
| `windows_powershell` | Event XML | 4104 script blocks | `windows/powershell.xml.log` | 5518 |
| `windows_system` | Event XML | 7036 | `windows/system.xml.log` | 5518 |
| `aws_cloudtrail` | CloudTrail record JSON, one per line | SSO users (console/CLI) in office hours, workload roles 24/7 (Lambda, EC2, CI via GitHub OIDC), STS, KMS, SSM, S3 data events, ConsoleLogin | `cloud/aws/cloudtrail.json` | 5519 |
| `gcp_audit` | Cloud Audit Logs `LogEntry` JSON (AuditLog payload) | Admin Activity + Data Access: Compute, GCS, IAM, GKE, BigQuery, Secret Manager, Cloud Run deploys | `cloud/gcp/audit.json` | 5520 |
| `azure_activity` | Azure Activity Log record JSON (Administrative) | VM start/deallocate, deployments, web apps, NSG rules, storage listKeys, backups; Start + Success records per operation | `cloud/azure/activity.json` | 5521 |
| `entra_signin` | Entra ID `SignInLogs` record JSON | interactive sign-ins to M365, Teams, Azure Portal, AWS SSO, Salesforce, GitHub; MFA, conditional access, device, location, ASN | `cloud/azure/signin.json` | 5522 |
| `entra_audit` | Entra ID `AuditLogs` record JSON | MFA-service and My Apps user updates, security info registration, managed-identity certificate roll-over, helpdesk password resets, account enable/disable, B2B invitations, role assignments, app owners and secrets, user consent to apps | `cloud/azure/audit.json` | 5525 |
| `m365_audit` | Office 365 Management Activity API JSON | SharePoint/OneDrive file operations, MailItemsAccessed/Send, inbox rules and auto-replies, Azure AD logons | `cloud/m365/audit.json` | 5523 |
| Suricata (ids profile) | `eve.json` (alert, dns, http, tls, smb, flow, fileinfo...) | benign PCAPs (DNS, HTTPS, HTTP, file-share SMB), regenerated every 30 s | `output/suricata/eve.json` | - |

The formats were modelled on the sample logs that `elastic/integrations` uses for its parser tests.
The unit tests check every template against those shapes. Baseline rates follow an office-hours curve
(`LOGGEN_DIURNAL=false` for a flat rate) and scale with `LOGGEN_RATE`. At the defaults, peak traffic is
roughly 36 lines/s: 29 on-premises (about 10 of them auditd records, since one audited event is
several records) and 7 cloud. Cloud workloads run around the clock; humans appear in
cloud logs during office hours, from the office NAT or from their own (stable) home IP.

## Examples

The [`samples/`](https://github.com/R4z1xx/log-generator/tree/main/samples) folder of the repository holds
example logs for every source (file and syslog forms, readable JSON for the cloud sources, Suricata
alerts), regenerated with `make samples`.

## Fidelity

Every source is checked against real logs produced by a real instance of the product before it is
considered done: field names and nesting, value types and formats, timestamps and version-specific
fields. Reference samples come from the Elastic integrations test logs, Splunk attack_data, OTRF
Security-Datasets and vendor documentation. Where no capture exists, the format is derived from the
product's source code. Known, deliberate differences are documented in each source's
`templates/<source>/source.yml`.

Enrichment such as GeoIP, ASN or asset lookups is **not** added to the logs: that is the SIEM's job.
The generator only makes sure the raw values (for example attacker IPs from hosting providers in a
given country) behave realistically once enriched.


See also: [Attack scenarios](Attack-scenarios) · [Sending to a SIEM](Sending-to-a-SIEM).

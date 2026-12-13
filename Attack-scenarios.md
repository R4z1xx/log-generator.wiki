Within one run, every step shares the same entities. The victim's IP, the user and the C2 domain are
identical in the firewall, Sysmon and IDS logs, so correlation and pivots work.

| Scenario | Sources involved | ATT&CK |
|---|---|---|
| `ssh_bruteforce_success` | IDS scan, FortiGate deny/DNAT/IPS, auth.log + auditd failures, then success, sudo root shell, useradd, sudo group, sudoers.d drop-in (same session, tty and uids in both logs) | T1046, T1110.001, T1078, T1548.003, T1136.001, T1098 |
| `phishing_macro_c2` | FortiGate, Sysmon 1/3/11/13/22, 4688, 4104, IDS (PowerShell UA, .top DNS), 60 s beaconing | T1566, T1059.001, T1547.001, T1071.001 |
| `password_spray_ntlm` | 4625 + 4776 for 25 users, 4740 lockouts, one success | T1110.003 |
| `web_sqli_scan` | Nginx sqlmap requests, FortiGate IPS, Suricata `ET SCAN Sqlmap` | T1190 |
| `external_port_scan` | FortiGate implicit deny flood, IDS SYN scan | T1046 |
| `vpn_impossible_travel` | FortiGate SSL-VPN from France, then failures and success from another country | T1078, T1133 |
| `lateral_movement_psexec` | 4648, FortiGate SMB, 4624 NTLM, 5140/5145 ADMIN$ `PSEXESVC.exe` and IPC$ `svcctl`, 7045 PSEXESVC, Sysmon 1 | T1021.002, T1569.002 |
| `rogue_domain_admin` | 4720/4722, 4728 Domain Admins, 4624, 1102 log cleared | T1136.002, T1098, T1070.001 |
| `dcsync` | Sysmon 1 mimikatz `lsadump::dcsync`, 4769 to the DC, FortiGate DCE-RPC, 4624 on the DC, 4662 replication rights (Get-Changes, Get-Changes-All, filtered set) by a user account with the same logon ID | T1003.006 |
| `targeted_kerberoast` | Sysmon 1 PowerView, 5136 + 4738 SPN added to an admin account, 4769 RC4 (`0x17`) ticket for it, SPN removed within minutes | T1558.003, T1098 |
| `asrep_roast` | Sysmon 1, 4738 "Don't Require Preauth" enabled (`%%2096`), Rubeus, 4768 pre-auth type 0 with RC4, flag turned back off (`%%2064`) | T1558.004, T1098 |
| `malware_download_blocked` | FortiGate DNS, antivirus and web filter | T1189 |
| `dynamic_dns_beacon` | Sysmon 22 + FortiGate DNS every 30 s, Suricata `ET DYN_DNS` | T1071.004, T1568 |
| `schtasks_persistence` | 4688, 4698 + **replayed** Sysmon recording | T1053.005 |
| `lsass_dump_procdump` | RDP 4624 type 10, FortiGate RDP + **replayed** procdump 4688, Sysmon 10 | T1003.001 |
| `aws_iam_persistence` | CloudTrail: leaked CI access key from a VPS, discovery, region sweep denied by SCP, CreateUser + AdministratorAccess + access key + console password, ConsoleLogin without MFA | T1078.004, T1136.003, T1098.001 |
| `aws_s3_exfil_trail_tamper` | CloudTrail: stolen SSO session, S3 enumeration, bulk GetObject, public bucket policy, GuardDuty DeleteDetector, StopLogging | T1550.001, T1530, T1562.008 |
| `gcp_sa_key_cryptomining` | GCP audit: leaked service-account key, new key on a privileged SA, SetIamPolicy (outsider editor), GPU instances in unused regions with quota errors | T1098.001, T1578.002, T1496 |
| `entra_password_spray` | Entra sign-ins + M365 logons: one hosting IP, 50126 for 30 accounts, 50053 lockouts, a valid password stopped by MFA (50074) | T1110.003 |
| `entra_mfa_fatigue_bec` | Entra 500121 push bombing then success from abroad, attacker registers its own Authenticator (Entra audit), M365 hiding/forwarding inbox rule, mailbox sync, SharePoint bulk download, fraudulent email | T1621, T1098.005, T1564.008, T1114.002, T1534 |
| `entra_oauth_consent_phishing` | Entra sign-in to a look-alike app, user consent to mail scopes (4 correlated audit records), mailbox read by the app from a hosting IP (M365) | T1566.002, T1528, T1550.001, T1114.002 |
| `entra_app_credential_persistence` | Risky admin sign-in, new client secret on an existing app registration, extra owner, Graph Mail.Read application permission, Application Administrator role | T1078.004, T1098.001, T1098.003 |
| `azure_privesc_runcommand` | Risky Entra sign-in to the Azure Portal, Owner role to a backdoor service principal, VM Run Command, storage listKeys, diagnostic settings deleted | T1098.003, T1651, T1562.008 |
| `*_replay` | **replayed** real recordings: Kerberos spray, explicit-credential spray, encoded PowerShell, rundll32, OTRF Mimikatz | various |

## Benign look-alikes

Legitimate activity that matches the same detections as an attack. They are marked
`"verdict": "benign"` in the ground truth, so an alert on one of them counts as a false positive.

| Scenario | Looks like | What happens |
|---|---|---|
| `admin_psexec_maintenance` | `lateral_movement_psexec` | An admin runs PsExec as themselves from their own workstation, in the day, for `gpupdate`, `ipconfig /flushdns`, a spooler restart or an update scan: 5140/5145 ADMIN$ and svcctl, 7045 PSEXESVC, Sysmon 1, no 4648 |
| `admin_spn_registration` | `targeted_kerberoast` | `setspn -S` registers the SQL Server SPNs on `svc_sql` (5136 + 4738); the SPNs stay and clients get AES tickets |
| `entra_connect_sync` | `dcsync` | The Entra Connect `MSOL_` account pulls changes with Get-Changes / Get-Changes-All every 2 minutes |
| `stale_credentials_lockout` | `password_spray_ntlm` | A phone keeps syncing mail with an old password: one account fails NTLM through Exchange every few minutes until 4740 |
| `offboarding_batch` | ESCU "Windows Multiple Accounts Disabled" | End-of-month offboarding: 6 to 9 departed accounts disabled (4725 + 4738) in a few minutes |

## Scheduling

The generator launches a random weighted scenario every `LOGGEN_SCENARIO_MIN`–`MAX` seconds
(default 5–15 min), with up to 3 running at once. Each scenario's `hours` scales its weight by the
local time of day:

| `hours` | Working hours (weekdays 08–18) | 07–08 and 18–20 | Nights and weekends | Used by |
|---|---|---|---|---|
| `office` | 1 | 0.3 | 0.02 | user-driven attacks (phishing, MFA fatigue, consent phishing, malware on a workstation) and IT work |
| `after_hours` | 0.2 | 0.6 | 1 | hands-on intrusions (lateral movement, credential theft, AD and cloud persistence) |
| `any` | 1 | 1 | 1 | Internet noise (scans, brute force, password spraying, impossible travel) |

`loggen scenario` / `make scenario` run a scenario at once, whatever the time.

## Ground truth

Every scenario run is recorded in `output/logs/_ground_truth/scenarios.jsonl`: run id, verdict
(`malicious` or `benign`, plus `twin_of` for look-alikes), MITRE techniques, start and end time,
and the entities involved (victim host and IP, user, attacker IP, domains). Use it to check that the
right alerts fired and that the look-alikes did not, or to score automation.

## Running one on demand

```bash
make scenario NAME=phishing_macro_c2               # real-time pacing
make scenario NAME=ssh_bruteforce_success FAST=1   # skip the waits between steps
```


See also: [Writing scenarios](Writing-scenarios) · [Replayed attacks](Replayed-attacks).

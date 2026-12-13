```yaml
name: my_scenario
description: what it simulates
mitre: [T1110.001]
weight: 1                         # relative chance of being picked
hours: any                        # office (user-driven), after_hours (hands-on intrusion) or any (Internet noise)
verdict: malicious                # or benign: legitimate activity that looks like an attack
twin_of: lateral_movement_psexec  # benign only: the attack it resembles (optional)
entities:                         # evaluated once per run, shared by every step
  attacker_ip: "{{ ext_ip() }}"
  victim: "{{ pick_host('workstation') }}"
  user: "{{ owner_of(victim) }}"
steps:
  - source: fortigate             # templates/<source>/<template>.j2
    template: traffic_forward
    vars: {src_host: "{{ victim }}", dst_ip: "{{ attacker_ip }}", dst_port: 443}
    count: {min: 5, max: 10}      # repeat (int or range); `i` is the index
    every: {min: 1, max: 3}       # seconds between repeats
  - sleep: {min: 10, max: 30}
  - parallel: [ ...steps... ]     # run concurrently (e.g. beaconing from several sources)
  - replay: lsass_procdump        # dataset from datasets.yml
    pins: {victim: "{{ victim }}", user: "{{ user }}"}
  - pcap:                         # traffic for Suricata (ids profile)
      - {kind: http, src: "{{ victim.ip }}", dst: "{{ attacker_ip }}", host: evil.test, uri: /a.ps1, ua: "curl/8.0"}
      - {kind: dns, src: "{{ victim.ip }}", server: 10.10.10.10, qname: evil.test, answer: "{{ attacker_ip }}"}
      - {kind: syn_scan, src: "{{ attacker_ip }}", dst: "{{ victim.ip }}", ports: "1-1024", open_ports: [445]}
      - {kind: tls, src: "{{ victim.ip }}", dst: "{{ attacker_ip }}", sni: evil.test, profile: tool, repeat: 5}
      - {kind: smb, src: "{{ ws.ip }}", dst: "{{ srv.ip }}", user: "{{ admin.sam }}", domain: "{{ inv.netbios_domain }}",
         workstation: "{{ ws.name }}", server_name: "{{ srv.name }}", dns_domain: "{{ inv.domain }}",
         share: ADMIN$, action: write, files: [{name: tool.exe, size: 200000}], pipes: [svcctl]}
```

## Network traffic (`pcap` steps)

Every flow accepts `repeat: N`. Flow kinds:

| kind | What is generated | Suricata events |
|------|-------------------|---------|
| `dns` | UDP query + A answer | `dns` |
| `http` | full TCP session, request + response body | `http`, `fileinfo` |
| `tls` | TLS 1.3 handshake (SNI, ALPN, key share) then encrypted records. `profile`: `browser`, `windows` or `tool` give different cipher/extension lists, so different JA3 values. `exchanges`, `up`/`down` (record size ranges) shape the session | `tls` (sni, ja3, ja3s) |
| `smb` | SMB2 (3.0.2) negotiate, NTLM auth over SPNEGO, optional named pipes on IPC$ (`pipes`), tree connect to `share`, create + read/write + close per file in `files`. `success: false` stops at STATUS_LOGON_FAILURE. A list in `user` makes one session per account (password spray) | `smb` (incl. `ntlmssp` user/domain/host), `fileinfo` |
| `syn_scan` | SYN to each port, SYN/ACK on `open_ports`, RST elsewhere | `flow` |

TLS keys, NTLM responses and file contents are random filler: the sessions carry realistic metadata
but no real credentials or payloads.

## Template helpers

Each template documents the variables it accepts in its header comment. Template and expression
helpers include `pick_user(admin=, department=)`, `pick_host(role)`, `get_host(name)`, `get_user(sam)`,
`owner_of(host)`, `ext_ip(country=, hosting=)` (pins the IP's GeoIP country and ASN), `int_ip(net)`,
`egress_ip()`, `user_ip(user)` / `home_ip(user)`, `geo_cc(ip)` / `geo_city(ip)` / `asn(ip)`,
`mal_domain()`, `choice`, `weighted`, `wpick`, `randint`, `chance`, `guid()`, `hexid(n)`, `winpath(...)`
(builds Windows paths without escaping problems) and `fake` (Faker). Cloud helpers: `cloud` (the
estate), `cloud_user('aws'|'gcp'|'azure')`, `aws_account(env)`, `aws_identity(account, user=|role=|iam_user=|service=)`,
`upn(user)`, `entra_oid(user)`, `office_hours()`, `clock()`. Filters include `win_ts`, `sysmon_ts`,
`epoch_ns`, `tzoffset`, `isoz(frac)` (UTC ISO-8601), `json` (compact, field order kept), `prune`, `x`
(XML-escape) and `b64utf16` (PowerShell `-EncodedCommand`). `make validate` renders every template and
dry-runs every scenario.

See also: [Attack scenarios](Attack-scenarios) · [Development](Development).

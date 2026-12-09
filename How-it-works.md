loggen runs as one Docker container (the **generator**), plus optional containers for a local syslog
receiver (`sink` profile) and for network IDS data (`ids` profile: tcpreplay + Suricata).

## Architecture

```mermaid
flowchart LR
    subgraph config["config/ and templates/ (mounted read-only)"]
        direction TB
        INV["inventory.yml<br/>users, hosts, subnets,<br/>firewall, cloud estate"]
        TPL["templates/SOURCE/*.j2<br/>one Jinja template<br/>per event type"]
        SCN["scenarios/*.yml<br/>attack stories"]
        DS["datasets.yml<br/>real recorded attacks"]
    end

    subgraph gen["generator container"]
        direction TB
        ID["company identity<br/>random, persisted"]
        BL["baseline scheduler<br/>office-hours curve"]
        SR["scenario runner<br/>shared entities per run"]
        RP["replayer<br/>rebase time, rewrite hosts/users"]
        RN["renderer<br/>Jinja + helpers"]
        FMT["formatters<br/>raw line, RFC 3164, RFC 5424"]
        PG["PCAP builder"]
    end

    subgraph out["outputs"]
        direction TB
        FILES[("./output/logs/**<br/>one file per source")]
        SYS["syslog TCP/UDP/TLS<br/>one port per log type"]
        GT[("ground truth<br/>scenarios.jsonl")]
    end

    subgraph ids["ids profile (optional)"]
        direction TB
        TR["tcpreplay on dummy0"] --> SUR["Suricata + ET Open"]
        SUR --> EVE[("./output/suricata/eve.json")]
    end

    INV --> ID --> RN
    TPL --> RN
    BL --> RN
    SCN --> SR --> RN
    SR --> GT
    BL --> PG
    SR --> PG --> TR
    DS --> RP --> FMT
    RN --> FMT
    FMT --> FILES
    FMT --> SYS

    FILES --> COL["Elastic Agent, Splunk UF / SC4S,<br/>Sekoia forwarder, Vector..."]
    SYS --> COL
    EVE --> COL
    COL --> SIEM[("your SIEM")]
```

## The life of one event

 The baseline scheduler (or a scenario step) picks a source and a template.
The renderer fills it from the inventory with consistent entities, the formatter adds the transport
framing, and the outputs write it:

```mermaid
flowchart LR
    A["pick source + template<br/>(weights in source.yml)"] --> B["render Jinja template<br/>user, host, IPs from the inventory"]
    B --> C["vendor-format record<br/>FortiGate kv, Event XML,<br/>auditd, CloudTrail JSON..."]
    C --> D{"output"}
    D -->|file| E["raw line, as the product<br/>writes it on disk"]
    D -->|syslog| F["RFC 3164 / 5424 header<br/>+ the same record"]
```

## A scenario run

 Entities are drawn once and every step reuses them, so the attacker IP, the victim
and the session line up across products, the way a real incident does. Here is
`ssh_bruteforce_success`:

```mermaid
sequenceDiagram
    autonumber
    participant R as scenario runner
    participant S as Suricata (PCAP)
    participant F as FortiGate
    participant A as auth.log
    participant U as audit.log (auditd)
    participant G as ground truth

    Note over R: entities: attacker_ip, bastion, victim_user, backdoor
    R->>S: SYN scan from attacker_ip to the bastion
    R->>F: inbound denies, then SSH allowed by the DNAT policy
    par password guessing
        R->>A: Failed password ... from attacker_ip
        R->>U: USER_AUTH / USER_LOGIN res=failed addr=attacker_ip
    end
    R->>F: IPS SSH.Connection.Brute.Force
    R->>U: PAM records, LOGIN, USER_LOGIN res=success (ses, tty)
    R->>A: Accepted password for victim_user from attacker_ip
    R->>U: commands, sudo root shell (same ses and tty)
    R->>A: sudo lines with the same tty
    R->>U: useradd, usermod -aG sudo, write to /etc/sudoers.d
    R->>A: new user backdoor (same uid as in audit.log)
    R->>G: run id, MITRE techniques, entities, start and end time
```

## Three kinds of activity

* **Baseline.** Each source has a rate (events/s at peak) and a weighted mix of templates. Rates follow
  an office-hours curve and the company timezone; cloud workloads run around the clock.
* **Scenarios.** Every 5 to 15 minutes a weighted random attack scenario starts (up to 3 at once). Its
  entities (victim, attacker IP, user, domains) are drawn once and shared by every step, so the same
  incident is visible and correlatable in every log it touches. See [Attack scenarios](Attack-scenarios).
* **Replays.** Some scenarios replay real recorded attacks, rebased to the current time and rewritten
  onto the company's hosts and users. See [Replayed attacks](Replayed-attacks).


See also: [Log sources](Log-sources) · [Configuration](Configuration).

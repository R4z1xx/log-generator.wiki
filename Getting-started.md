Requirements: Docker with Compose v2. Internet access on first start (attack datasets, Suricata rules).

```bash
cp .env.example .env              # or: make env
make up                           # generator only; logs appear under ./output/logs/
make logs                         # follow what it is doing
```

To try the syslog path without a SIEM, set `SYSLOG_ENABLED=true` in `.env` and run `make up-sink`. The
`sink` container writes what it receives to `./output/sink/tcp-<port>.log`.

For network IDS data, set `LOGGEN_PCAP=true` and run `make up-ids` (or `make up-all`).

Fire a scenario on demand, for example to test one detection rule or a SOAR playbook:

```bash
make scenario NAME=phishing_macro_c2           # real-time pacing
make scenario NAME=ssh_bruteforce_success FAST=1   # skip the waits between steps
make list                                      # every source, scenario and dataset
```

Every scenario run is recorded in `output/logs/_ground_truth/scenarios.jsonl`. Each record holds the
run id, MITRE techniques, start and end time, and the entities involved (victim host and IP, user,
attacker IP, domains). Use it to check that the right alerts fired, or to score automation.

## Make targets

| Command | What it does |
|---|---|
| `make up` / `make down` | start / stop the generator (files in `./output/logs`) |
| `make up-sink` | generator + local syslog receiver (`./output/sink`); needs `SYSLOG_ENABLED=true` |
| `make up-ids` / `make up-all` | generator + Suricata (needs `LOGGEN_PCAP=true`) / everything |
| `make logs` / `make ps` | follow the generator's log / container status |
| `make list` | every source, scenario and dataset |
| `make sample SOURCE=fortigate N=5` | print sample events of one source |
| `make samples` | regenerate the example logs in `./samples` |
| `make scenario NAME=… [FAST=1]` | run one scenario now |
| `make identity` / `make new-identity` | show / change the fictitious company |
| `make validate` / `make test` | render every template and dry-run every scenario / run the test suite |
| `make fetch` | download the attack datasets upfront |
| `make clean` | stop and delete output and volumes (a new company on the next start) |


See also: [Sending to a SIEM](Sending-to-a-SIEM) · [Configuration](Configuration).

## Project layout

```
src/loggen/
  engine.py        wiring: config, inventory, baseline scheduler, outputs, stats
  inventory.py     the fake company (users, hosts, networks) from inventory.yml + identity.py
  render.py        Jinja environment, template helpers and filters
  scenarios.py     scenario runner and ground truth
  replay.py        real datasets: download, timestamp rebase, entity rewrite
  events.py        Event object and formatters (raw, line, RFC 3164, RFC 5424)
  outputs.py       file (rotation), syslog (TCP/UDP/TLS, backoff, buffering), stdout
  auditd.py        audit.log record builder (sessions, serials, encoding)
  cloud.py, geo.py cloud estate, IP geolocation and ASN pinning
  pcapgen.py, protocols.py   PCAP builder (DNS, HTTP, TLS, SMB, scans) for Suricata
  windows.py       Event XML helpers and the NXLog-style JSON conversion
  sink.py, cli.py  test syslog receiver, command line
templates/         one folder per log source: source.yml + Jinja templates in vendor format
config/            generator.yml, inventory.yml, datasets.yml, scenarios/
ids/               tcpreplay replayer image, Suricata launch script
integrations/      Elastic / Splunk / Sekoia ingestion guides
tests/             pytest suite (formats, cloud schemas, auditd rules, replay, outputs, pcaps, scenarios)
```

## Tests

`make test` builds the test stage of the Dockerfile: the pytest suite plus `loggen validate`. CI runs
the same in `.github/workflows/ci.yml`. The suite checks every template against the real formats,
the cloud record schemas, the auditd encoding rules, replay transforms, outputs, PCAPs and the
cross-source consistency of the scenarios.

## Adding a log source

1. Create `templates/<source>/source.yml` (formats, facility, rate, template weights) and one Jinja
   template per event type. Each template documents the variables it accepts in its header comment.
2. Find real samples of the product's logs (Elastic integrations test logs, Splunk attack_data, OTRF
   Security-Datasets, vendor docs) and compare field names, nesting, value formats and timestamps
   with the generated output. A source is not done until it matches real logs.
3. Add the source to `config/generator.yml` (rate, file path, syslog output and port), to
   `.env.example`, to the sink's listeners in `docker-compose.yml`, and to the
   [Log sources](Log-sources) and [Sending to a SIEM](Sending-to-a-SIEM) pages.
4. Add it to the parametrized tests in `tests/` and run `make test`.


See also: [Writing scenarios](Writing-scenarios) · [Log sources](Log-sources).

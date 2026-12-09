* The generator runs non-root with a read-only root filesystem, no capabilities, and a 1 CPU / 512 MB
  limit. A heartbeat healthcheck is exposed to `docker compose ps`.
* Output files rotate at 100 MiB with 3 backups (`max_bytes` / `backups` in `generator.yml`).
  Suricata's `eve.json`, `stats.log` and `fast.log` are copy-truncated
  at 200 MB with one backup (`LOG_MAX_MB` on the suricata service).
* If the syslog destination is unreachable, the generator retries with backoff (up to 30 s) and buffers
  up to 50,000 events per output, then drops and counts them. Throughput, drops and queue sizes are
  logged every 60 s (`stats eps=…`).
* The IDS containers run in their own network namespace. PCAPs are replayed onto a `dummy0` interface,
  so nothing is sent on a real network, and Suricata stamps events with the current time. Drop your
  own PCAPs (for example from malware-traffic-analysis.net) in `./pcaps/`: one is mixed in every 10
  loops. Their IPs are not rewritten to the inventory.
* `make scenario` runs in a second process that appends to the same files as the generator. Each line
  is a single `O_APPEND` write, so lines never interleave, and only the main process rotates files. If
  the ids profile isn't running, scenario PCAPs stop being queued at 200 files.
* `make down` keeps the `loggen-state` (company identity), `loggen-cache` (downloaded datasets) and
  `suricata-lib` (rules) volumes. `make clean` removes them along with `./output`. Two instances on the
  same Docker host need different project names (`docker compose -p lab2 ...`), or they share these
  volumes and therefore the same company.
* `make test` builds the test stage: unit tests plus `loggen validate`. CI runs the same in
  `.github/workflows/ci.yml`.

See also: [Configuration](Configuration) · [Development](Development).

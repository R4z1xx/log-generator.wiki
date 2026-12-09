Datasets come from [Splunk attack_data](https://github.com/splunk/attack_data) (XmlWinEventLog) and
[OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (JSON). On first use they are
downloaded into the `loggen-cache` volume (`make fetch` to do it upfront). Each replay applies two
transforms:

* **Timestamp rebase.** The first event lands at "now" and the original gaps are kept, capped at
  `replay.max_gap` (5 s by default). Every ISO timestamp in the event is shifted in its own format,
  including `SystemTime`, Sysmon `UtcTime` and OTRF `@timestamp`.
* **Entity rewrite.** Hosts, users, AD domains (FQDN and NetBIOS) and internal IPs are mapped onto the
  inventory with a stable hash: `win-dc-974` always becomes the same DC, and the busiest host becomes the
  scenario's victim. Host/IP pairs seen in Sysmon network events are kept consistent. The Splunk
  forwarder's own noise is dropped.

To add a dataset, append an entry with its `media.githubusercontent.com` URL (attack_data uses Git LFS),
optionally trim it with `event_ids`, `channels` or `max_events`, then reference it from a scenario with
`- replay: <name>`.

See also: [Attack scenarios](Attack-scenarios) · [Writing scenarios](Writing-scenarios).

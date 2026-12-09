**loggen** simulates the IT estate of a fictitious company (Active Directory, Windows and Linux
servers, a FortiGate, a proxy, a public website, AWS, GCP, Azure / Entra ID and Microsoft 365) and
writes the logs that estate would produce, in each product's native format. Benign activity runs all
day; on top of it, attack scenarios play out across several log sources with the same victim,
attacker and user, the way a real incident does.

It is a **log generator only**: parsing, enrichment, correlation and detection stay in your SIEM, done
by the same collectors and parsers you use in production.

## Start here

| Page | Read it to |
|---|---|
| [How it works](How-it-works) | understand the moving parts (diagrams) |
| [Getting started](Getting-started) | run it in two minutes |
| [Log sources](Log-sources) | see every log type, its format, file and port |
| [Attack scenarios](Attack-scenarios) | see the attacks, their ATT&CK techniques and the ground truth |
| [Sending to a SIEM](Sending-to-a-SIEM) | ship the logs to Elastic, Splunk, Sekoia or anything else |
| [Configuration](Configuration) | change rates, the company, outputs, `.env` |
| [Writing scenarios](Writing-scenarios) | build your own attack stories |
| [Operations](Operations) | resource limits, rotation, buffering, volumes |
| [Development](Development) | code layout, tests, adding a log source |

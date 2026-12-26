<p align="center">
  <img src="img/pcap-banner.png" width="800" alt="PcapParser.py banner">
</p>

# PcapParserPy

Offline network traffic analysis and defensive scan evidence detection. Originally created by Bernard Avenatti in 2019; modernized in version 2.0.0.

## Quick start

Requires Python 3.10+; no third-party runtime dependencies.

```sh
python -m pcapparserpy captures/combo_scan.pcap
python -m pcapparserpy captures/combo_scan.pcap --format json > report.json
python -m pcapparserpy captures/combo_scan.pcap --format csv > observations.csv
python -m pcapparserpy captures/combo_scan.pcap --threshold 20
python -m unittest discover -s tests -v
```

Optional installation: `python -m pip install .`, then use `pcapparserpy`.

## Python API

```python
from pcapparserpy import analyze
report = analyze('captures/combo_scan.pcap', threshold=10)
print(report['counts'])
print(report['tcp_outcomes'])
```

## How it works

The reader streams classic PCAP records, decodes TCP/UDP headers, correlates TCP handshakes using both endpoint addresses and ports plus sequence checks, and aggregates distinct destination ports by source, destination and evidence type. No packets are transmitted. No application payload is exported.

<p align="center">
  <img src="img/howitworks.png" width="600" alt="Pcap Parser Explainer">
</p>

| Evidence | Meaning |
|---|---|
| syn | Initial TCP SYN observed |
| connect | Observed completed handshake |
| halfopen | SYN/ACK followed by initiator reset |
| null / xmas / fin | Exact unusual TCP flag patterns |
| udp / empty_udp | UDP traffic / zero-length UDP payload |
| refused | Correlated reset response to SYN |
| pending / synack | Incomplete observed handshake state |

Counts are packet or observed outcome counts, not distinct ports. Observations separately list distinct ports and whether the configurable threshold is met. The threshold applies across the entire capture, not a time window. Normal traffic can meet it; none of these indicators proves malicious intent. Refused connections cannot reliably distinguish connect and half-open scanning, so they are reported separately.

## Supported formats and limits

Classic PCAP, both byte orders and microsecond/nanosecond timestamps; Ethernet/VLAN, raw IP, Linux cooked v1/v2; IPv4 and IPv6 TCP/UDP. Fragmented traffic and unsupported protocols are skipped; malformed frames are counted. Corrupt capture records fail explicitly. PCAPNG, reassembly, ICMP correlation, live capture and checksum verification are not implemented. Timestamps use floating-point seconds; capture ordering is assumed. Memory grows with distinct port groups and outstanding flows. Retransmissions can contribute to packet counts. UDP traffic alone does not establish a scan. Use Wireshark or another validated forensic tool for independent confirmation.

## Migration

`pcapparser.py` retains the five original scan function names and accepts paths without extension checks. Connect and half-open functions now count observed classified outcomes only, not refused connections. The old internal classes and working-directory config file are removed. Use CLI options instead. Original captures are preserved under `captures/`.

## License

MIT; see LICENSE.

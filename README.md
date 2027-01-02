# PacketDive

[![Python 3.11 and 3.12](https://img.shields.io/badge/Python-3.11%20%7C%203.12-blue)](https://www.python.org/downloads/)
[![Scapy](https://img.shields.io/badge/Scapy-packets-blue)](https://scapy.net/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-Isolation%20Forest-orange)](https://scikit-learn.org/)
[![MIT license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

PacketDive reads network traffic from a capture file or a live interface.
It logs DNS queries, HTTP requests and server names from TLS handshakes when
they're visible. You can watch new events in a terminal dashboard.

[Compare connections with a baseline](#compare-connections-with-a-baseline)
to see when a host tries a new destination or port.

## Platforms

The offline test suite and installed-command check run on Windows, Ubuntu
Linux and macOS with Python 3.11 and 3.12. Start with the offline demo to
check your installation. It uses a generated capture and needs no capture
privileges. Other Linux distributions and Unix systems such as FreeBSD
are outside the automated test matrix.

Live capture also depends on the host. Windows uses Npcap. On Linux the
capture user needs permission to open the interface, and on macOS it needs
access to the BPF devices. The CI tests use saved packets. They do not
validate a physical adapter, VPN or driver.

## Setup

### Install the command

In a Python 3.11 or 3.12 virtual environment with Git installed, run:

```sh
python -m pip install "git+https://github.com/skgpt254/PacketDive.git"
packetdive --help
```

You can now run `packetdive --read traffic.pcap --case-dir case-001` from
the folder containing your capture. Use a new case folder for each run.
For live capture, run `packetdive --interface NAME` and open
`packetdive-dashboard` in a second terminal in the same folder.
Replace `NAME` with your capture interface. Both commands write or read
logs relative to the working directory.

### Run the examples or develop locally

Clone the repository to get the sample generators and tests:

```sh
git clone https://github.com/skgpt254/PacketDive.git
cd PacketDive
python -m venv .venv
```

Activate the environment in each terminal you use.

- Windows PowerShell: `.\.venv\Scripts\Activate.ps1`
- Linux or macOS: `source .venv/bin/activate`

Install the dependencies from the project folder.

```sh
python -m pip install -e .
```

## Offline demo

Try a single DNS query without capturing traffic or using administrator rights.

```sh
python examples/make_sample.py
python py_ndr/main.py --read sample.pcap
```

The first command creates `sample.pcap`. If the file already exists, skip that
step. The second command prints `Total packets: 1` and adds a DNS event for
`example.org` to `logs/live_events.jsonl`.

To read another capture, replace `sample.pcap` with its path. PacketDive uses
the timestamps in the file to measure time between packets.

## Use a capture from another tool

PacketDive reads PCAP and PCAPNG files with Scapy. Use a capture you have
permission to inspect. Choose the steps for the tool you already use.

| Tool | How to get a file for PacketDive |
| --- | --- |
| [Wireshark](https://www.wireshark.org/docs/wsug_html_chunked/ChIOSaveSection.html) | Choose **File → Save As** and save the capture as `traffic.pcapng`. |
| [tcpdump](https://github.com/the-tcpdump-group/tcpdump/blob/master/tcpdump.1.in) | Use `-w traffic.pcap` when recording. Pass that file to PacketDive. |
| [TShark](https://www.wireshark.org/docs/man-pages/tshark.html) | Use `-w traffic.pcapng` to save packets. |
| [Pktmon](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon-etl2pcap) | Convert a Windows trace with `pktmon etl2pcap PktMon.etl --out traffic.pcapng`. |
| Scapy | Save a packet list with `wrpcap("traffic.pcap", packets)`. |

From the project folder, run the command below. Replace the filename with
the path to your capture.

```sh
python py_ndr/main.py --read traffic.pcapng
```

### Other tools you might use

These are optional tools for working with network traffic. PacketDive
takes packet captures as input. For example, if you use Zeek or Suricata,
give PacketDive the original capture that you used to create the logs.

- **Inspect packets and investigate captures** — Termshark, NetworkMiner, Zui
- **Monitor traffic and detect threats** — Zeek, Suricata, Snort, ntopng
- **Search and review network data** — Arkime, Security Onion, Malcolm, Elastic, OpenSearch
- **Build packet tools or observe traffic on a network** — PF_RING, DPDK, eBPF/XDP, Cilium/Hubble, PcapPlusPlus

## Live capture

Only capture traffic you have permission to inspect. You'll need permission
to open the network interface and a capture driver such as Npcap on Windows.

In the first terminal, start the capture from the project folder.

```sh
cd py_ndr
python main.py
```

In a second terminal, activate the same environment and start the dashboard
from the project folder.

```sh
cd py_ndr
python -m ui.dashboard
```

Both commands use the `logs` folder in the current directory. Press Ctrl+C
to stop capture. Press Q in the event table to close the dashboard.

### Browse and inspect events

Open `packetdive-dashboard` for the live log or run
`packetdive-dashboard --log case-001/events.jsonl` for a saved investigation.
The dashboard indexes the JSONL file in batches, starting with the oldest
event. Keep the file to revisit it after restarting. The temporary local
search index is removed when the dashboard closes.

| Control | What it does |
| --- | --- |
| Arrows, Page Up/Down or mouse wheel | Scroll within the current 100-row page |
| `p` / `n` | Go to the previous or next page of matches |
| `g` | Jump to the newest matching event |
| `/` | Search the UTC time, event type, priority, addresses or evidence. Press Enter to return to the table. |
| Priority menu | Combine High, Review or Info with the search text |
| Space in the table | Pause or resume dashboard updates. Capture keeps running. |
| `r` | Read the next batch now, including while paused |
| `f` | Follow the newest match across pages. Press again to browse manually. |
| Host field | Match an exact source or destination alongside search and priority |
| `s` / `d` in details | Browse events involving this source or destination, clearing the previous search and priority |
| Enter on a row | Open the full recorded evidence, source, destination, priority and time |
| Esc in details | Return to the same selection |

The status line counts new matches since you last jumped to the latest event
or changed your filters. Use `--refresh-interval 1` to check the file every
second (default 0.25 seconds). While paused, automatic reads stop until you
resume. Follow mode is optional. Paging back or inspecting an event leaves
follow mode.

In browsing mode, new arrivals do not pull you away from the page you are reading. Clear the
search and host fields and select **All priorities** to restore the full list. Rows over
64 KiB and malformed records are counted as skipped. A partial final line
is read when the writer finishes it. Keep logs private: evidence can include
internal addresses and hostnames.

If the dashboard stays empty, check that both terminals are in `py_ndr`.
If the wrong interface is active, set `INTERFACE` in `py_ndr/config.py` to
the name of your adapter. Keep captures and logs private.

## How PacketDive works

For live traffic, a background thread puts packets in a queue. The main
program reads them one at a time and saves a copy to a capture file.
In offline mode, it reads packets directly from the file you choose.

```mermaid
flowchart TD
    A[Network interface] --> B[Live capture]
    B --> C[Packet queue]
    C --> D[Main program]
    D --> E[Save live packets to a PCAP file]
    D --> G[Analyze packets]
    F[Existing PCAP file] --> G
    G --> H[Read DNS, HTTP and TLS details]
    G --> I[Check for port scans]
    G --> J[Look for unusual traffic]
    G --> M[Check the optional connection baseline]
    H --> K[Event log]
    I --> K
    J --> K
    M --> K
    K --> L[Terminal dashboard]
```

The dashboard reads past and new entries from the event log. Start it in the same
folder as the main program so both use the same log file.

## What triggers an alert?

- **Port scan.** By default, PacketDive flags an IPv4 or IPv6 source that starts TCP
  connections to 15 different ports on one destination within 10 seconds.
  Replies and repeated SYNs to the same port do not add to the count. After
  an alert, the same pair has a 10-second cooldown. The rule tracks the
  4,096 most recently active source and destination pairs.
- **Unusual traffic.** Every 30 seconds of packet time, an Isolation Forest
  compares packet counts and byte totals across source IPs. It needs at
  least five sources. A large transfer can stand out even during normal use.

Adjust the thresholds in `py_ndr/config.py`. For fewer traffic alerts, lower
`ML_CONTAMINATION` from its default of `0.05`.

## Compare connections with a baseline

A baseline is a list of the destinations and ports each host tried to reach
in a trusted capture. PacketDive uses that list to spot changes. It can
flag a new connection attempt even if the host sends very little traffic.

### Try the demo

Run these commands from the project folder after [setup](#setup).
The demo uses made-up addresses and requires no live capture.

1. Create two sample captures. If you already have the sample files, skip
   this step.

   ```sh
   python examples/baseline_demo.py
   ```

2. Learn the usual connections from the first capture.

   ```sh
   python py_ndr/main.py --read usual.pcap --learn-baseline usual.baseline.json
   ```

3. Compare the second capture with the saved baseline.

   ```sh
   python py_ndr/main.py --read later.pcap --baseline usual.baseline.json
   ```

The terminal prints `Connection changes: 1`. Open `logs/live_events.jsonl`
and look for `BASELINE_ALERT`. The message tells you what changed.

```text
192.0.2.30:8443 | new destination and new port for 192.0.2.10
```

In the first capture, `192.0.2.10` tried to reach `192.0.2.20:443`. In the
second, it also tried `192.0.2.30:8443` twice. PacketDive reports that
change once. Check whether you expected the new service.

### Use your own captures

Replace `usual.pcap` with a trusted capture of normal traffic and
`later.pcap` with a newer capture from the same network. Either file can
be PCAP or PCAPNG. Pick a new name for the baseline when you train again.
PacketDive leaves existing baselines intact.

For live traffic, follow the [live capture steps](#live-capture). From
`py_ndr/`, use this command to start the engine with the baseline saved
in the project folder.

```sh
python main.py --baseline ../usual.baseline.json
```

Select Review in the dashboard to see connection changes. PacketDive checks IPv4
TCP connection attempts from hosts it saw during training. It skips new
source addresses. The baseline stores IP addresses and ports, so keep it
private. It holds up to 100,000 distinct connections. Each run remembers
the last 4,096 changes to limit repeat alerts.

## Save a case for review

Use `--case-dir` to keep one capture's results together. From the project
folder, try this after the [baseline demo](#compare-connections-with-a-baseline).

```sh
python py_ndr/main.py --read later.pcap --baseline usual.baseline.json --case-dir case-001
```

Open `case-001/summary.json` for the packet count, capture time range and event
counts by type and priority. Use `case-001/events.jsonl` to see the individual
events. Offline timestamps are Unix seconds from the capture. A final batch
alert uses the time of the last packet processed. The baseline is optional.

Choose a fresh folder for each run. PacketDive refuses to reuse one. If a
read fails, the folder may contain a partial timeline. A successful run
prints the case path after writing the summary. Keep case files private.

## Folder structure

```text
PacketDive/
├── .github/workflows/
│   └── tests.yml          # Runs the tests on GitHub
├── examples/
│   ├── baseline_demo.py  # Creates two captures for comparison
│   └── make_sample.py     # Creates the sample capture
├── py_ndr/
│   ├── cli.py             # Implements the packetdive command
│   ├── main.py            # Starts PacketDive from a checkout
│   ├── config.py          # Interface, filters and alert settings
│   ├── core/
│   │   ├── __init__.py
│   │   ├── baseline.py    # Compares TCP connections
│   │   ├── capture.py     # Reads live packets
│   │   ├── replay.py      # Writes the offline event timeline and summary
│   │   ├── pcap_parser.py # Reads saved packets
│   │   ├── analysis.py    # Reads protocol details and checks for scans
│   │   ├── ml_analyzer.py # Spots unusual traffic
│   │   └── storage.py     # Saves live packets
│   └── ui/
│       ├── __init__.py
│       └── dashboard.py   # Shows events and alerts
├── tests/
│   ├── test_case.py
│   ├── test_baseline.py
│   └── test_packetdive.py
├── .gitignore
├── CONTRIBUTING.md
├── LICENSE
├── README.md
├── pyproject.toml         # Package metadata and commands
└── requirements.txt
```

PacketDive creates `logs/` in the folder where you run it. The offline demo
also creates `sample.pcap` in the project folder.

## Tests and contributions

Run the tests from the project folder. They use synthetic packets and work offline.

```sh
python -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to report a bug or submit a fix.

[MIT license](LICENSE)

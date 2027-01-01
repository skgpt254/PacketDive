# PacketDive

[![Python 3.11 and 3.12](https://img.shields.io/badge/Python-3.11%20%7C%203.12-blue)](https://www.python.org/downloads/)
[![Scapy](https://img.shields.io/badge/Scapy-packets-blue)](https://scapy.net/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-Isolation%20Forest-orange)](https://scikit-learn.org/)
[![MIT license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

PacketDive reads network traffic from a capture file or a live interface.
It logs DNS queries, HTTP requests and server names from TLS handshakes when
they're visible. You can watch new events in a terminal dashboard.

## Setup

Install Python 3.11 or 3.12. In a terminal, run:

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
python -m pip install -r requirements.txt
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

Both commands use the `logs` folder in the current directory. The dashboard
shows events written after it starts. Press Ctrl+C in each terminal to stop.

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

The dashboard reads new entries from the event log. Start it in the same
folder as the main program so both use the same log file.

## What triggers an alert?

- **Port scan.** By default, PacketDive flags a source IP that sends TCP
  packets to 15 different destination ports within 10 seconds.
- **Unusual traffic.** Every 30 seconds of packet time, an Isolation Forest
  compares packet counts and byte totals across source IPs. It needs at
  least five sources. A large transfer can stand out even during normal use.

Adjust the thresholds in `py_ndr/config.py`. For fewer traffic alerts, lower
`ML_CONTAMINATION` from its default of `0.05`.

## Compare connections with a baseline

A host can reach a new service without sending much traffic. PacketDive can
flag that change by comparing TCP connection attempts with a trusted capture.

Try it from the project folder. The demo creates two small files with
made-up addresses. Run it in a fresh folder if those files already exist.

```sh
python examples/baseline_demo.py
python py_ndr/main.py --read usual.pcap --learn-baseline usual.baseline.json
python py_ndr/main.py --read later.pcap --baseline usual.baseline.json
```

Expect `Connection changes: 1`. The log explains why:

```text
192.0.2.30:8443 | new destination and new port for 192.0.2.10
```

The first capture shows that host connecting to `192.0.2.20:443`. The second
includes two attempts to reach the new service. PacketDive reports the
change once and leaves the baseline alone. A new service is worth checking,
especially if you don't recognize it.

For live capture, run `python main.py --baseline ../usual.baseline.json`
from `py_ndr`. The dashboard shows these alerts in yellow.

- Train on a representative capture from the same network. Only IPv4 TCP
  connection attempts from sources in the baseline are checked. An attempt
  can fail or be retried. The check does not inspect payloads.
- The baseline stores source IPs, destination IPs and ports. Keep it private.
  Training refuses to overwrite an existing file. Use a new name to retrain.
- A baseline holds up to 100,000 distinct connections. Each run remembers
  the last 4,096 changed connections to cut down on repeated alerts.

## Folder structure

```text
PacketDive/
├── .github/workflows/
│   └── tests.yml          # Runs the tests on GitHub
├── examples/
│   ├── baseline_demo.py  # Creates two captures for comparison
│   └── make_sample.py     # Creates the sample capture
├── py_ndr/
│   ├── main.py            # Starts live capture or reads a file
│   ├── config.py          # Interface, filters and alert settings
│   ├── core/
│   │   ├── __init__.py
│   │   ├── baseline.py    # Compares TCP connections
│   │   ├── capture.py     # Reads live packets
│   │   ├── pcap_parser.py # Reads saved packets
│   │   ├── analysis.py    # Reads protocol details and checks for scans
│   │   ├── ml_analyzer.py # Spots unusual traffic
│   │   └── storage.py     # Saves live packets
│   └── ui/
│       ├── __init__.py
│       └── dashboard.py   # Shows events and alerts
├── tests/
│   ├── test_baseline.py
│   └── test_packetdive.py
├── .gitignore
├── CONTRIBUTING.md
├── LICENSE
├── README.md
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

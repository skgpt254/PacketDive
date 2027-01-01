# Packet Dive
**Advanced Python-Based Network Detection & Response (NDR) Engine**

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Scapy](https://img.shields.io/badge/Scapy-Packet%20Crafting-orange.svg)](https://scapy.net/)
[![Scikit-Learn](https://img.shields.io/badge/scikit--learn-Machine%20Learning-yellow.svg)](https://scikit-learn.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)

**Packet Dive** is a lightweight, high-performance Network Detection and Response (NDR) prototype. Inspired by enterprise platforms like Darktrace and Corelight, it leverages deep packet inspection (DPI), heuristic signatures, and unsupervised Machine Learning to monitor, analyze, and flag anomalous network behavior in real-time.

🔗 **Repository:** [https://github.com/skgpt254/PacketDive.git](https://github.com/skgpt254/PacketDive.git)

---

## Core Features

* **Live & Offline Modes:** Sniff traffic directly from your NIC or ingest massive offline `.pcap` files using memory-efficient generators.
* **AI Anomaly Detection:** Utilizes Scikit-Learn's `IsolationForest` to flag unusual packet counts and byte totals per source IP without requiring pre-labeled data.
* **Heuristic Threat Hunting:** Detects aggressive reconnaissance techniques like rapid multi-port scanning using sliding time-windows.
* **Layer 7 DPI:** Extracts metadata from unencrypted HTTP, decodes DNS queries, and parses Server Name Indications (SNI) from TLS/HTTPS Client Hello handshakes.
* **Decoupled TUI Dashboard:** A stunning, asynchronous split-screen Terminal User Interface built with `rich`, separating the heavy packet-processing engine from the visualization layer.

---

## Architecture & Logic

Packet Dive is built on a **Producer-Consumer architecture** with a bounded queue between capture and analysis.
```mermaid
graph TD
    classDef producer fill:#1e40af,stroke:#93c5fd,stroke-width:2px,color:#fff
    classDef queue fill:#475569,stroke:#cbd5e1,stroke-width:2px,color:#fff
    classDef engine fill:#047857,stroke:#6ee7b7,stroke-width:2px,color:#fff
    classDef analyzer fill:#065f46,stroke:#a7f3d0,stroke-width:1px,color:#fff
    classDef storage fill:#86198f,stroke:#f0abfc,stroke-width:2px,color:#fff
    classDef ui fill:#b91c1c,stroke:#fca5a5,stroke-width:2px,color:#fff

    subgraph T1["Terminal 1: Backend Daemon"]
        direction TB
        A["Capture Engine<br/>(Producer Thread)"]:::producer
        Q[("Thread-Safe Packet Queue")]:::queue
        C["Analysis Engine<br/>(Consumer Thread)"]:::engine
        
        A -- "Raw Packets<br/>(store=False)" --> Q
        Q -- "Polls for processing" --> C
        
        subgraph MA["Modular Analyzers"]
            L7["L7 Analyzer<br/>HTTP/DNS/SNI"]:::analyzer
            AA["Anomaly Analyzer<br/>Port Scan Heuristics"]:::analyzer
            ML["ML Analyzer<br/>Isolation Forest AI"]:::analyzer
        end
        
        C --> L7
        C --> AA
        C --> ML
        
        Log[("JSONL Logs & PCAP")]:::storage
        
        L7 -- "Writes Events" --> Log
        AA -- "Writes Alerts" --> Log
        ML -- "Writes AI Flags" --> Log
    end

    subgraph T2["Terminal 2: Frontend TUI"]
        direction TB
        UI["Rich TUI Dashboard<br/>(Asynchronous)"]:::ui
        Log -. "Tails & Parses Real-Time" .-> UI
    end
```

### 1. The Capture Engine (Producer)
Runs on a dedicated daemon thread. It uses kernel-level BPF (Berkeley Packet Filter) to strip out noise (like ARP/STP) before passing raw bytes to Scapy. Crucially, Scapy's `store=False` flag is utilized to prevent RAM exhaustion. Captured packets are pushed into a thread-safe queue.

### 2. The Analysis Engine (Consumer)
Pulls packets from the queue and distributes them across three primary modules:
* **L7 Analyzer:** Parses application-layer payloads.
* **Anomaly Analyzer:** Maintains a stateful, sliding time-window of destination ports per source IP to detect port scanning.
* **ML Analyzer:** Extracts feature vectors (packet count, total bytes) per IP. Every `N` seconds, it feeds these vectors into an Isolation Forest algorithm.

### 3. The Isolation Forest Logic

Instead of defining what "bad" traffic looks like, the ML model randomly partitions the traffic data. Because anomalies (like a sudden 5GB data transfer) are rare and statistically distant from normal web browsing, they require fewer algorithmic "splits" to isolate. The detector flags outliers in batches with at least five source IPs. Review alerts in context.

---

## Installation & Setup

Use Python 3.11 or 3.12. Run these commands from a terminal.

```sh
git clone https://github.com/skgpt254/PacketDive.git
cd PacketDive
python -m venv .venv
```

Activate the environment with `source .venv/bin/activate` on Linux or macOS,
or `.\.venv\Scripts\Activate.ps1` in Windows PowerShell. Then install dependencies.

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

## Offline demo

From the repository root, generate a single synthetic DNS query and analyze it.
This works without live capture or elevated privileges. The generator creates
`sample.pcap` once and refuses to overwrite an existing file.

```sh
python examples/make_sample.py
python py_ndr/main.py --read sample.pcap
```

Expect `Total packets: 1` and a DNS event for `example.org` in
`logs/live_events.jsonl`. The log is appended to on subsequent runs.
Use `--read` with your own authorized capture to analyze it offline.
Scan detection uses packet timestamps, so replay speed does not change the window.

## Live capture and dashboard

Capture only traffic you have permission to inspect. Live capture requires
packet capture permissions and a compatible capture driver (Npcap on Windows).
Set the interface and filter in `py_ndr/config.py` if the defaults are unsuitable.
From the repository root, start the engine with the required privileges.

```sh
cd py_ndr
python main.py
```

In a second terminal, activate the same environment and run the dashboard
from the same directory. It displays new events as they arrive.

```sh
cd py_ndr
python -m ui.dashboard
```

Both commands use the same relative log path.
Stop with Ctrl+C. Keep the captures and logs private.

## Troubleshooting & Common Errors

| Error / Issue | Cause | Resolution |
| --- | --- | --- |
| **`PermissionError: Operation not permitted`** | The script lacks socket-binding privileges. | Run `main.py` with `sudo` (Linux/Mac) or as an Administrator (Windows). |
| **Spam of `Unknown cipher suite` Warnings** | Scapy is complaining about modern TLS 1.3 GREASE ciphers sent by your browser. | Packet Dive silences this internally via `logging.getLogger("scapy.runtime").setLevel(logging.ERROR)` in `main.py`. Ensure this line remains at the top of the file. |
| **No Packets Showing in Dashboard** | Scapy selected the wrong default network interface. | Edit `config.py` and manually set `INTERFACE` to your active adapter (e.g., `INTERFACE = "wlan0"`). |
| **"AI Alert" Fatigue (Too many red alerts)** | The Isolation Forest model is too sensitive or analyzing local heavy-hitters (like media servers). | Open `py_ndr/config.py` and lower `ML_CONTAMINATION` to `0.005`. Open `core/ml_analyzer.py` and whitelist your local IPs or increase the minimum packet threshold. |
| **`ModuleNotFoundError` on Dashboard** | You are running the script from inside the `ui` folder. | Always execute `python -m ui.dashboard` from the root `PacketDive` directory. |

---

## 📂 Project Structure

```text
PacketDive/
├── requirements.txt
├── examples/
├── tests/
└── py_ndr/
    ├── core/                   # Core mechanics and packet processing
    │   ├── __init__.py
    │   ├── capture.py          # Multithreaded Scapy sniffer
    │   ├── analysis.py         # L7 & Heuristic orchestrator
    │   ├── storage.py          # PCAP writer
    │   ├── pcap_parser.py      # Offline generator-based PCAP reader
    │   └── ml_analyzer.py      # Scikit-Learn Isolation Forest implementation
    ├── ui/                     # Visualization layer
    │   ├── __init__.py
    │   └── dashboard.py        # Rich-based Terminal User Interface
    ├── logs/                   # Auto-generated JSONL logs and PCAP dumps
    ├── config.py               # Global tunable parameters
    └── main.py                 # Application entry point and CLI args
    
```

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, tests and pull requests.

## License

This project is licensed under the MIT License - see the LICENSE file for details.

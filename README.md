# PacketDive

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

## What triggers an alert?

- **Port scan.** By default, PacketDive flags a source IP that sends TCP
  packets to 15 different destination ports within 10 seconds.
- **Unusual traffic.** Every 30 seconds of packet time, an Isolation Forest
  compares packet counts and byte totals across source IPs. It needs at
  least five sources. A large transfer can stand out even during normal use.

Adjust the thresholds in `py_ndr/config.py`. For fewer traffic alerts, lower
`ML_CONTAMINATION` from its default of `0.05`.

## Tests and contributions

Run the tests from the project folder. They use synthetic packets and work offline.

```sh
python -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to report a bug or submit a fix.

[MIT license](LICENSE)

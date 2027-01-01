# Leave this unset to use Scapy's default interface.
INTERFACE = None
BPF_FILTER = "ip"

# Count distinct TCP destination ports per source IP.
PORT_SCAN_THRESHOLD = 15
SCAN_WINDOW = 10  # seconds

# Expected share of unusual sources in each batch.
ML_CONTAMINATION = 0.05
ML_BATCH_TIME = 30  # seconds

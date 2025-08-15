

# Packet Sniffer — Summary

**What it does**

* Uses Python + Scapy to capture live network traffic.
* For each packet, records: **Timestamp, Source IP, Destination IP, Protocol (TCP/UDP/ICMP/Other), Length (bytes)**.
* Prints packets to the terminal and appends them to **`packet_log.csv`**.

**Input**

* No file input. The input is your **live network traffic** (e.g., browsing, streaming, downloads).

**Output**

* **Console (live):** lines like
  `2025-08-15 14:55:23 | 192.168.1.5 -> 142.250.182.238 | TCP | Length: 66`
* **CSV file:** `packet_log.csv` with columns
  `Timestamp,Source IP,Destination IP,Protocol,Length`

**How to run**

1. Install Scapy: `pip install scapy`
2. Save code as `sniffer.py`
3. Run with elevated privileges:

   * **Windows:** open CMD as Administrator → `python sniffer.py`
   * **Linux/macOS:** `sudo python3 sniffer.py`
4. Stop with **Ctrl+C**.

**Notes**

* Shows **IPs** by default (no domain names unless you add reverse DNS).
* **Windows requires Npcap** (WinPcap-compatible).
* Firewalls/AV may prompt because packet capture is sensitive.

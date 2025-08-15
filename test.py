from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, Raw
from datetime import datetime
import socket
import csv
import struct

csv_file = "packet_log.csv"

# Write CSV header
with open(csv_file, mode='w', newline='') as file:
    writer = csv.writer(file)
    writer.writerow(["Timestamp (Minutes)", "Source", "Destination", "Protocol", "Length", "Domain"])

# Function to extract SNI from TLS handshake
def get_tls_sni(packet):
    try:
        if Raw in packet and packet[TCP].dport == 443:
            data = packet[Raw].load
            if data[0] == 0x16:  # TLS Handshake
                # Skip record header
                handshake_type = data[5]
                if handshake_type == 0x01:  # Client Hello
                    # Find SNI extension
                    server_name_start = data.find(b'\x00\x00')  # Extension type 0 (SNI)
                    if server_name_start != -1:
                        # Read domain length
                        domain_len = struct.unpack('!H', data[server_name_start+5:server_name_start+7])[0]
                        domain = data[server_name_start+7:server_name_start+7+domain_len].decode()
                        return domain
    except:
        pass
    return None

# Packet handler
def process_packet(packet):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    proto = "Other"
    domain = ""

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        length = len(packet)

        # DNS Query
        if packet.haslayer(DNS) and packet.haslayer(DNSQR):
            proto = "DNS"
            domain = packet[DNSQR].qname.decode().strip('.')

        # TCP traffic
        elif TCP in packet:
            proto = "TCP"
            # Extract SNI if possible
            sni = get_tls_sni(packet)
            if sni:
                domain = sni

        # UDP traffic
        elif UDP in packet:
            proto = "UDP"

        # Reverse DNS fallback
        if not domain:
            try:
                domain = socket.gethostbyaddr(dst_ip)[0]
            except:
                domain = dst_ip

        # Print to console
        print(f"{timestamp} | {src_ip} -> {dst_ip} | {proto} | {length} | {domain}")

        # Save to CSV
        with open(csv_file, mode='a', newline='') as file:
            writer = csv.writer(file)
            writer.writerow([timestamp, src_ip, dst_ip, proto, length, domain])

print("[*] Starting enhanced packet sniffer... Press Ctrl+C to stop.")
sniff(prn=process_packet, store=False)

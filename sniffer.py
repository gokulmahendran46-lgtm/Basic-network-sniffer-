from scapy.all import sniff, IP, TCP, UDP, ICMP

def process_packet(packet):
    print("\n" + "=" * 60)

    # Check if packet contains an IP layer
    if packet.haslayer(IP):
        ip = packet[IP]

        print(f"Source IP      : {ip.src}")
        print(f"Destination IP : {ip.dst}")
        print(f"Protocol Number: {ip.proto}")

        # Detect protocol
        if packet.haslayer(TCP):
            print("Protocol       : TCP")
            print(f"Source Port    : {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")

        elif packet.haslayer(UDP):
            print("Protocol       : UDP")
            print(f"Source Port    : {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")

        elif packet.haslayer(ICMP):
            print("Protocol       : ICMP")

        else:
            print("Protocol       : Other")

        # Display payload (if available)
        if packet.payload:
            payload = bytes(packet.payload)
            if payload:
                print("\nPayload (Hex):")
                print(payload.hex()[:100])   # First 100 hex characters

# Capture 10 packets
print("Capturing 10 packets...")
sniff(prn=process_packet, count=10, store=False)
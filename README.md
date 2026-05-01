🔐 Basic Network Sniffer (CodeAlpha Internship Task 1)
📌 Project Overview

This project is developed as part of the **CodeAlpha Cyber Security Internship (Task 1)**.
The objective is to build a **basic network sniffer** that captures, analyzes, and displays network packets in real time.

🎯 Objective

* Capture live network traffic packets
* Analyze packet structure and content
* Display source and destination IP addresses
* Identify protocols used in communication
* Detect suspicious port activity
* Understand how data flows in a network


🛠️ Technologies Used

* Python
* Scapy Library
* Jupyter Notebook / VS Code
* Npcap (for Windows packet capture)


⚙️ Features

* 📡 Real-time packet capturing
* 🌐 Displays Source & Destination IP
* 🔍 Identifies Protocol (IP layer)
* 🔢 Detects TCP Ports
* ⚠️ Alerts for suspicious ports (21, 22, 23, 80, 443)
* 📦 Displays packet payload (partial)
* 📝 Logs packet data into a file (`packets_log.txt`)


💻Code Implementation

--python
from scapy.all import sniff, TCP, IP

packet_count = 0
suspicious_ports = [21, 22, 23, 80, 443]

def packet_callback(packet):
    global packet_count
    packet_count += 1

    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst
        proto = packet[IP].proto

        print(f"\nPacket #{packet_count}")
        print(f"From: {src} → To: {dst}")
        print(f"Protocol: {proto}")

        if packet.haslayer(TCP):
            dport = packet[TCP].dport
            print(f"Port: {dport}")

            # Payload
            payload = bytes(packet[TCP].payload)
            print(f"Payload: {payload[:50]}")

            if dport in suspicious_ports:
                print("[⚠️ ALERT] Suspicious Port Activity!")

            with open("packets_log.txt", "a") as f:
                f.write(f"{src} -> {dst} | Port: {dport} | Protocol: {proto}\n")

print("Starting Packet Sniffer...")
sniff(prn=packet_callback, store=False, count=10)
--
How to Run
 Step 1: Install Required Library

```bash
pip install scapy

Step 2: Install Npcap (Windows Only)

* Download and install Npcap
* Enable **WinPcap compatibility mode**

Step 3: Run the Program

* Open Jupyter Notebook or VS Code
* Run the script
* Generate network activity:

  * Open a browser (YouTube, Google, etc.)
  * Or run `ping google.com`

📊 Sample Output

Starting Packet Sniffer...

Packet #1
From: 192.168.1.5 → To: 142.250.183.14
Protocol: 6
Port: 443
Payload: b'GET / HTTP/1.1...'
[⚠️ ALERT] Suspicious Port Activity!

📁 Output File

The program creates a log file:

packets_log.txt

This file stores captured packet details including:

* Source IP
* Destination IP
* Port number
* Protocol


📚 Learning Outcomes

* Understanding of TCP/IP networking
* Packet structure and protocol analysis
* Real-time traffic monitoring
* Basics of network security
* Hands-on experience with Scapy

✅ Conclusion

This project demonstrates how network packets can be captured and analyzed using Python. It provides a strong foundation for cybersecurity concepts such as traffic monitoring, protocol analysis, and basic intrusion detection.

🔗 Internship Details
* Internship: CodeAlpha Cyber Security
* Task: Task 1 - Basic Network Sniffer

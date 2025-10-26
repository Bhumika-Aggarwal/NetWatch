# 🌐 NetWatch – Live Network Traffic Monitor

**NetWatch** is a real-time Wi-Fi network monitoring system built with **Python** and **Flask**.  
It captures live packets from your Wi-Fi interface and displays them on a local web dashboard with charts and insights.

## Features
- Live packet capture using **Scapy**
- Hostname resolution (shows `hostname (IP)`)
- Protocol detection (HTTP, HTTPS, DNS, TCP, UDP, ICMP, etc.)
- Live charts (packet rate) and dashboard (protocol pie + top devices)
- Smart insights and network health indicator

## Requirements
Install dependencies:
```bash
pip install -r requirements.txt

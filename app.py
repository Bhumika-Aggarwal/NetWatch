from flask import Flask, render_template_string, jsonify
from scapy.all import sniff
import threading, time, datetime, socket

app = Flask(__name__)

packets_data = []
packet_counts = [] 
MAX_PACKETS = 50
MAX_POINTS = 20

# Try to resolve IPs to hostnames for readability
def resolve_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return ip

# Detect real protocols by port numbers
def detect_protocol(pkt):
    if pkt.haslayer("TCP"):
        sport = pkt["TCP"].sport
        dport = pkt["TCP"].dport
        if sport == 80 or dport == 80:
            return "HTTP"
        elif sport == 443 or dport == 443:
            return "HTTPS"
        elif sport == 21 or dport == 21:
            return "FTP"
        elif sport == 22 or dport == 22:
            return "SSH"
        elif sport == 25 or dport == 25:
            return "SMTP"
        elif sport == 110 or dport == 110:
            return "POP3"
        elif sport == 53 or dport == 53:
            return "DNS"
        else:
            return "TCP"

    elif pkt.haslayer("UDP"):
        sport = pkt["UDP"].sport
        dport = pkt["UDP"].dport
        if sport == 53 or dport == 53:
            return "DNS"
        else:
            return "UDP"

    elif pkt.haslayer("ICMP"):
        return "ICMP"
    else:
        return "Other"

# Capture packets continuously in background
def capture_packets():
    def process_packet(pkt):
        if pkt.haslayer("IP"):
            proto = detect_protocol(pkt)
            src_ip = pkt["IP"].src
            dst_ip = pkt["IP"].dst
            src_name = resolve_hostname(src_ip)
            dst_name = resolve_hostname(dst_ip)
            packets_data.append({
                "src": f"{src_name} ({src_ip})",
                "dst": f"{dst_name} ({dst_ip})",
                "proto": proto,
                "time": datetime.datetime.now().strftime("%H:%M:%S")
            })
            if len(packets_data) > MAX_PACKETS:
                packets_data.pop(0)

    print("🌐 Starting live capture on Wi-Fi...")
    sniff(iface="Wi-Fi", prn=process_packet, store=False)

# Update packet count for chart every 3 sec
def update_packet_count():
    while True:
        count = len(packets_data)
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        packet_counts.append({"time": timestamp, "count": count})
        if len(packet_counts) > MAX_POINTS:
            packet_counts.pop(0)
        time.sleep(3)

threading.Thread(target=capture_packets, daemon=True).start()
threading.Thread(target=update_packet_count, daemon=True).start()

# Main page
HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>🌐 NetWatch - Live Network Monitor</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body { font-family: Arial; background: #0f172a; color: #e2e8f0; text-align: center; }
        h1 { color: #60a5fa; }
        table { margin: auto; width: 90%; border-collapse: collapse; background: #1e293b; }
        th, td { padding: 10px; border-bottom: 1px solid #334155; }
        th { color: #93c5fd; background: #0f172a; }
        tr:hover { background: #334155; }
        .time { color: #9ca3af; font-size: 12px; }
        .counter { font-size: 18px; color: #22c55e; margin: 10px; }
        canvas { background: #1e293b; border-radius: 10px; padding: 10px; margin: 20px auto; }
    </style>
</head>
<body>
    <h1>🌐 NetWatch - Live Network Monitor</h1>
    <a href="/dashboard" style="background:#2563eb;color:white;padding:8px 15px;border-radius:8px;text-decoration:none;">📊 Go to Dashboard</a>
    <p>📡 Monitoring Interface: <b>Wi-Fi</b></p>
    <div class="counter">Total Packets Captured: <span id="total">0</span></div>
    <p class="time">Last Updated: <span id="time">--:--:--</span></p>

    <canvas id="packetChart" width="800" height="200"></canvas>

    <table>
        <thead>
            <tr><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th></tr>
        </thead>
        <tbody id="packetTable"></tbody>
    </table>

    <script>
        const ctx = document.getElementById('packetChart').getContext('2d');
        const chart = new Chart(ctx, {
            type: 'line',
            data: {
                labels: [],
                datasets: [{
                    label: 'Packets Captured (every 3 sec)',
                    data: [],
                    borderColor: '#60a5fa',
                    backgroundColor: 'rgba(96,165,250,0.2)',
                    borderWidth: 2,
                    fill: true,
                    tension: 0.3
                }]
            },
            options: {
                scales: {
                    x: { ticks: { color: '#e2e8f0' } },
                    y: { ticks: { color: '#e2e8f0' } }
                },
                plugins: { legend: { labels: { color: '#e2e8f0' } } }
            }
        });

        async function fetchPackets() {
            const res = await fetch('/packets');
            const data = await res.json();
            const table = document.getElementById("packetTable");
            table.innerHTML = "";
            data.packets.forEach(pkt => {
                const row = `<tr>
                    <td>${pkt.time}</td>
                    <td>${pkt.src}</td>
                    <td>${pkt.dst}</td>
                    <td>${pkt.proto}</td>
                </tr>`;
                table.innerHTML += row;
            });
            document.getElementById("total").textContent = data.total;
            document.getElementById("time").textContent = new Date().toLocaleTimeString();
        }

        async function fetchChart() {
            const res = await fetch('/packet_counts');
            const data = await res.json();
            chart.data.labels = data.map(d => d.time);
            chart.data.datasets[0].data = data.map(d => d.count);
            chart.update();
        }

        setInterval(() => { fetchPackets(); fetchChart(); }, 3000);
        fetchPackets(); fetchChart();
    </script>
</body>
</html>
"""

# Dashboard
DASHBOARD_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>📊 NetWatch - Network Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body { font-family: Arial; background: #0f172a; color: #e2e8f0; text-align: center; }
        h1 { color: #60a5fa; }
        .container { display: flex; flex-wrap: wrap; justify-content: center; gap: 30px; margin-top: 30px; }
        .card { background: #1e293b; padding: 20px; border-radius: 15px; box-shadow: 0 0 10px #334155; }
        table { border-collapse: collapse; width: 100%; margin-top: 10px; }
        th, td { padding: 8px; border-bottom: 1px solid #334155; text-align: left; }
        th { color: #93c5fd; }
        .health { font-size: 22px; margin-top: 10px; }
        a { color: #60a5fa; text-decoration: none; }

        .glow-green { background: rgba(34,197,94,0.15); border: 1px solid #22c55e; box-shadow: 0 0 15px #22c55e55; animation: pulseGreen 2s infinite; }
        .glow-yellow { background: rgba(250,204,21,0.15); border: 1px solid #facc15; box-shadow: 0 0 15px #facc1555; animation: pulseYellow 2s infinite; }
        .glow-red { background: rgba(248,113,113,0.15); border: 1px solid #f87171; box-shadow: 0 0 15px #f8717155; animation: pulseRed 2s infinite; }

        @keyframes pulseGreen { 0%{box-shadow:0 0 8px #22c55e55;} 50%{box-shadow:0 0 20px #22c55e;} 100%{box-shadow:0 0 8px #22c55e55;} }
        @keyframes pulseYellow { 0%{box-shadow:0 0 8px #facc1555;} 50%{box-shadow:0 0 20px #facc15;} 100%{box-shadow:0 0 8px #facc1555;} }
        @keyframes pulseRed { 0%{box-shadow:0 0 8px #f8717155;} 50%{box-shadow:0 0 20px #f87171;} 100%{box-shadow:0 0 8px #f8717155;} }
    </style>
</head>
<body>
    <h1>📊 Network Stats Dashboard</h1>
    <a href="/" style="background:#22c55e;color:white;padding:8px 15px;border-radius:8px;text-decoration:none;">🔄 Back to Monitor</a>
    <div class="health">Network Health: <span id="health">Loading...</span></div>

    <div class="container">
        <div class="card" style="width:400px;">
            <h3>🔸 Protocol Usage</h3>
            <canvas id="protocolChart" width="400" height="300"></canvas>
        </div>

        <div class="card" style="width:400px;">
            <h3>🧍 Top Active Devices</h3>
            <table id="deviceTable"></table>
        </div>
    </div>

    <h3 style="color:#38bdf8;margin-top:25px;">🧠 Smart Network Insights</h3>
    <div id="insightBox" style="background:#1e293b;padding:12px;margin:10px auto;width:80%;border-radius:10px;color:#e2e8f0;">
    Loading insights...
    </div>

    <script>
        const ctx = document.getElementById('protocolChart').getContext('2d');
        const chart = new Chart(ctx, {
            type: 'pie',
            data: { labels: [], datasets: [{ data: [], backgroundColor: ['#60a5fa','#22c55e','#facc15','#f87171','#a78bfa'] }] },
            options: { plugins: { legend: { labels: { color: '#e2e8f0' } } } }
        });

        async function fetchStats() {
            const res = await fetch('/stats');
            const data = await res.json();

            chart.data.labels = Object.keys(data.protocols);
            chart.data.datasets[0].data = Object.values(data.protocols);
            chart.update();

            const table = document.getElementById("deviceTable");
            table.innerHTML = "<tr><th>Device</th><th>Packets Sent</th></tr>";
            Object.entries(data.devices).forEach(([dev, count]) => {
                table.innerHTML += `<tr><td>${dev}</td><td>${count}</td></tr>`;
            });

            document.getElementById("health").textContent = data.health;
        }

        async function updateInsights() {
            const res = await fetch('/packets');
            const data = await res.json();
            const packets = data.packets;
            const box = document.getElementById("insightBox");

            if (packets.length === 0) {
                box.textContent = "No data captured yet.";
                box.className = "";
                return;
            }

            const protoCount = {};
            const srcCount = {};
            packets.forEach(p => {
                protoCount[p.proto] = (protoCount[p.proto] || 0) + 1;
                srcCount[p.src] = (srcCount[p.src] || 0) + 1;
            });

            const topProto = Object.entries(protoCount).sort((a,b)=>b[1]-a[1])[0][0];
            const topSrc = Object.entries(srcCount).sort((a,b)=>b[1]-a[1])[0][0];
            const total = packets.length;

            let msg = "";
            box.className = "";

            if (total < 20) {
                msg = `🟢 Network is calm. Dominant protocol: ${topProto}.`;
                box.classList.add("glow-green");
            } else if (total < 80) {
                msg = `🟡 Normal traffic. ${topProto} packets dominate.`;
                box.classList.add("glow-yellow");
            } else {
                msg = `🔴 High load! ${topSrc} sending many ${topProto} packets.`;
                box.classList.add("glow-red");
            }

            box.textContent = msg;
        }

        fetchStats();
        setInterval(fetchStats, 5000);
        setInterval(updateInsights, 4000);
        updateInsights();
    </script>
</body>
</html>
"""

@app.route('/')
def home():
    return render_template_string(HTML_TEMPLATE)

@app.route('/dashboard')
def dashboard():
    return render_template_string(DASHBOARD_TEMPLATE)

@app.route('/packets')
def get_packets():
    return jsonify({"total": len(packets_data), "packets": packets_data[-MAX_PACKETS:]})

@app.route('/packet_counts')
def get_packet_counts():
    return jsonify(packet_counts)

@app.route('/stats')
def get_stats():
    from collections import Counter
    proto_counts = Counter(pkt['proto'] for pkt in packets_data)
    src_counts = Counter(pkt['src'] for pkt in packets_data)
    total = len(packets_data)
    if total < 20:
        health = "🟢 Normal"
    elif total < 60:
        health = "🟠 Moderate"
    else:
        health = "🔴 Busy"
    return jsonify({"protocols": dict(proto_counts), "devices": dict(src_counts), "total": total, "health": health})

if __name__ == '__main__':
    print("🌐 NetWatch running!")
    print("→ Open http://127.0.0.1:5000 in your browser")
    app.run(debug=True)

# 🚀 PCAP Analyzer - Quick Start Guide

Choose your preferred setup method below:

---

## ⚡ Method 1: Docker (Easiest - Recommended)

**Best for**: Web app access, no installation hassles, production-ready

### Prerequisites
- Docker Desktop (https://www.docker.com/products/docker-desktop)
- 5 minutes of your time

### Steps

1. **Navigate to project directory**
   ```bash
   cd pcap-analyzer
   ```

2. **Start the service**
   ```bash
   docker-compose up
   ```
   
   Wait for output:
   ```
   pcap-analyzer-1  | INFO:     Uvicorn running on http://0.0.0.0:8000
   ```

3. **Open in browser**
   ```
   http://localhost:8000
   ```

4. **Upload a PCAP file**
   - Drag & drop or click upload
   - Wait for analysis
   - View results in Beginner or Expert mode
   - Download reports (JSON, CSV, HTML)

5. **Stop when done**
   ```bash
   docker-compose down
   ```

---

## 🐍 Method 2: Local Python Setup

**Best for**: Development, library testing, customization

### Prerequisites
- Python 3.8 or higher
- pip (Python package manager)
- 10 minutes

### Steps

1. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

2. **Start the server**
   ```bash
   python -m uvicorn api.main:app --reload --host 0.0.0.0 --port 8000
   ```
   
   Output:
   ```
   INFO:     Uvicorn running on http://0.0.0.0:8000
   ```

3. **Open in browser**
   ```
   http://localhost:8000
   ```

4. **Use like Docker method above**

5. **Stop server**
   ```
   Press Ctrl+C in terminal
   ```

---

## 📚 Method 3: Standalone Library (Command-line)

**Best for**: Batch processing, automation, scripting

### Prerequisites
- Python 3.8+
- 5 minutes

### Basic Usage

1. **Install the library**
   ```bash
   pip install -r requirements.txt
   ```

2. **Analyze a PCAP file**
   ```bash
   python analyze.py your_capture.pcap
   ```

   **Output**:
   - Summary statistics to terminal
   - `your_capture.analysis.json` - Full analysis
   - `your_capture.stats.csv` - Protocol statistics
   - `your_capture.packets.csv` - Detailed packets
   - `your_capture.report.html` - HTML report

### Advanced Options

```bash
# Show detailed packet information
python analyze.py capture.pcap -f detailed

# Get raw JSON output
python analyze.py capture.pcap -f json

# Get CSV format
python analyze.py capture.pcap -f csv
```

### Use in Python Code

```python
from pcap_analyzer import PCAPParser, IssueDetector, ReportGenerator

# Parse PCAP
parser = PCAPParser('capture.pcap')
parser.parse()

# Get statistics
stats = parser.get_statistics()
print(f"Total packets: {stats['total_packets']}")

# Detect issues
packets = parser.get_packets()
detector = IssueDetector(packets)
issues = detector.detect_all()

# Print issues
for issue in issues:
    print(f"[{issue.severity}] {issue.title}")
    print(f"  → {issue.description}")
    print(f"  💡 {issue.suggested_fix}\n")

# Generate reports
reporter = ReportGenerator(stats, packets, [i.to_dict() for i in issues], parser.get_packet_flow())

# Save JSON
with open('report.json', 'w') as f:
    f.write(reporter.generate_json_report())

# Save HTML
with open('report.html', 'w') as f:
    f.write(reporter.generate_html_summary())
```

---

## 🧪 Testing with Sample PCAP Files

### Option A: Generate your own

**Linux/Mac**:
```bash
# Capture 100 packets from network interface
sudo tcpdump -i eth0 -w sample.pcap -c 100

# Or capture DNS traffic
sudo tcpdump -i eth0 -w dns.pcap port 53 -c 100
```

**Windows**:
- Use Wireshark (https://www.wireshark.org) to capture
- File → Export as .pcap

### Option B: Download public samples

Wireshark provides free sample files:
https://www.wireshark.org/download/sample-capture-files/

Popular ones:
- `dhcp.pcap` - DHCP protocol
- `dns.pcap` - DNS queries
- `http.pcap` - HTTP traffic
- `ssh-keys.pcap` - SSH connections

---

## 🌐 Deploy to Cloud (Free Tier)

### Railway.app (Recommended - Easiest)

1. **Create account** (https://railway.app)

2. **Install Railway CLI**
   ```bash
   npm install -g @railway/cli
   railway login
   ```

3. **Deploy**
   ```bash
   cd pcap-analyzer
   railway up
   ```

4. **Get public URL**
   ```bash
   railway domains
   ```

5. **Share your app!**
   ```
   https://your-app.railway.app
   ```

### Render.com

1. **Push to GitHub** (if not already)
   ```bash
   git push origin main
   ```

2. **Go to** https://render.com
   - Click "New +"
   - Select "Web Service"
   - Connect your GitHub repo

3. **Configure**:
   - Build Command: `pip install -r requirements.txt`
   - Start Command: `uvicorn api.main:app --host 0.0.0.0 --port 8000`

4. **Deploy!** (auto-deploys on push)

### Heroku

```bash
# Login
heroku login

# Create app
heroku create your-app-name

# Deploy
git push heroku main

# View logs
heroku logs --tail
```

---

## 📊 Example Workflows

### Workflow 1: Quick Web Analysis

```
1. docker-compose up
2. Open http://localhost:8000
3. Drag & drop PCAP file
4. View Beginner or Expert results
5. Download report
6. docker-compose down
```

**Time**: 2-3 minutes

### Workflow 2: Batch Processing

```bash
# Analyze multiple files
for file in *.pcap; do
    python analyze.py "$file" -f json
done

# Results: *.analysis.json files
```

**Time**: Depends on file count/size

### Workflow 3: Integration in Script

```python
# Automated analysis for monitoring
from pcap_analyzer import PCAPParser, IssueDetector

def check_pcap_health(pcap_file):
    parser = PCAPParser(pcap_file)
    parser.parse()
    
    detector = IssueDetector(parser.get_packets())
    issues = detector.detect_all()
    
    critical = [i for i in issues if i.severity.value == 'critical']
    
    if critical:
        send_alert(f"Found {len(critical)} critical issues")
        return False
    
    return True

# Daily cron job
if __name__ == '__main__':
    is_healthy = check_pcap_health('/var/log/pcaps/today.pcap')
    exit(0 if is_healthy else 1)
```

---

## 🐛 Troubleshooting

### Issue: "Port 8000 already in use"
```bash
# Change port in docker-compose.yml
ports:
  - "8001:8000"  # Use 8001 instead

# Or kill existing process
lsof -i :8000
kill -9 <PID>
```

### Issue: "Permission denied" on Linux
```bash
# Docker might need sudo
sudo docker-compose up

# Or add your user to docker group
sudo usermod -aG docker $USER
newgrp docker
```

### Issue: "File too large"
- Limit is 50MB for MVP
- Edit `api/main.py` line with `MAX_SIZE`
- Or process multiple smaller files

### Issue: "ModuleNotFoundError: No module named 'scapy'"
```bash
# Reinstall dependencies
pip install --upgrade scapy fastapi uvicorn

# Or use Docker to avoid this
docker-compose up
```

---

## 📈 What's Analyzed?

### Statistics Collected
- Total packets and bytes
- Capture duration
- Packets per second
- Protocol distribution
- Unique IP conversations

### Issues Detected
| Issue Type | Indicators | Impact |
|-----------|-----------|--------|
| TCP Retransmission | Same seq number twice | Network congestion |
| TCP Reset | RST flag set | Forced disconnection |
| DNS Failure | Non-zero response code | Resolution failure |
| SSL Handshake Fail | RST on port 443 early | HTTPS connection fail |
| Latency | >1s between packets | Slow response times |
| Packet Loss | Out-of-order seq | Data corruption risk |

---

## 📞 Need Help?

1. **Check README.md** - Comprehensive documentation
2. **Review troubleshooting** - Common issues above
3. **Inspect error messages** - Usually very descriptive
4. **Test with sample files** - Verify setup works

---

## 🎯 Next Steps

- ✅ Choose your setup method above
- ✅ Follow the steps
- ✅ Upload a PCAP file
- ✅ Review the analysis
- ✅ Download reports
- ✅ Share the tool!

**Happy analyzing!** 🚀

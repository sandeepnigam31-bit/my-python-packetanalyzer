# 📊 PCAP Analyzer - Professional Network Packet Analysis

A comprehensive packet capture analysis tool that explains network traffic flow and detects issues. Built with Python backend (FastAPI) and interactive HTML/CSS/JS frontend.

## ✨ Features

### Core Capabilities
- **PCAP Parsing**: Reads `.pcap` and `.pcapng` files up to 50MB
- **Issue Detection**: 
  - TCP retransmissions, resets, and timeouts
  - DNS resolution failures
  - SSL/TLS handshake issues
  - Packet loss and out-of-order packets
  - High latency detection

### User Modes
- **Beginner Mode**: Simple, visual explanations with color-coded issues
- **Expert Mode**: Detailed packet inspection, raw data views, and issue root-cause analysis

### Export Formats
- JSON (complete analysis data)
- CSV (statistics and packet details)
- HTML (printable report)

---

## 🚀 Quick Start

### Option 1: Docker (Recommended)

**Requirements**: Docker and Docker Compose

```bash
# Clone or download the project
cd pcap-analyzer

# Build and start the container
docker-compose up

# Visit in browser
# http://localhost:8000
```

The app will:
- Auto-detect PCAP files
- Parse and analyze them
- Display results in real-time
- Generate downloadable reports

**Stop the service**:
```bash
docker-compose down
```

---

### Option 2: Local Setup (Python)

**Requirements**: Python 3.8+, pip

```bash
# Install dependencies
pip install -r requirements.txt

# Start the server
uvicorn api.main:app --reload --host 0.0.0.0 --port 8000

# Open browser
# http://localhost:8000
```

---

### Option 3: Standalone Library

Use the `pcap_analyzer` library in your own Python project:

```python
from pcap_analyzer import analyze_pcap

# Analyze a PCAP file
results = analyze_pcap('/path/to/file.pcap')

# Access results
print(f"Total packets: {results['statistics']['total_packets']}")
print(f"Issues found: {results['issues']}")
print(f"Traffic flow: {results['traffic_flow']}")

# Export JSON report
import json
with open('report.json', 'w') as f:
    json.dump(results, f, indent=2)
```

---

## 📁 Project Structure

```
pcap-analyzer/
├── pcap_analyzer/                 # Python library (standalone, reusable)
│   ├── __init__.py                # Package initialization
│   ├── parser.py                  # PCAP file parsing engine
│   ├── detectors.py               # Issue detection engine
│   └── reporter.py                # Report generation
│
├── api/                           # FastAPI backend
│   └── main.py                    # REST API server
│
├── frontend/                      # Web UI
│   └── index.html                 # Complete HTML/CSS/JS app
│
├── Dockerfile                     # Container configuration
├── docker-compose.yml             # Orchestration
├── requirements.txt               # Python dependencies
└── README.md                      # This file
```

---

## 🔍 How It Works

### 1. File Upload
- Drag & drop or select a PCAP file (max 50MB)
- File is sent to FastAPI backend

### 2. Analysis Pipeline

```
PCAP File
    ↓
PCAPParser (extract packets)
    ↓
PacketData (structure each packet)
    ↓
IssueDetector (pattern matching)
    ├─ TCP Flow Analysis
    ├─ DNS Query Analysis
    ├─ SSL Handshake Check
    ├─ Latency Detection
    └─ Packet Loss Detection
    ↓
ReportGenerator (format output)
    ├─ JSON Report
    ├─ CSV Statistics
    ├─ HTML Summary
    └─ Web UI Display
```

### 3. Results Display

**Beginner Mode**:
- Health indicator (✓ Healthy / ⚠️ Warning / ❌ Critical)
- Key statistics cards
- Protocol distribution chart
- Plain English issue explanations
- Top conversations table

**Expert Mode**:
- Full packet table (first 100 packets)
- Detailed issue analysis with affected packet numbers
- Raw JSON export
- Advanced filtering and inspection

---

## 🛠️ API Endpoints

### `POST /api/analyze`
Upload and analyze a PCAP file

**Request**:
```bash
curl -F "file=@capture.pcap" http://localhost:8000/api/analyze
```

**Response**:
```json
{
  "success": true,
  "analysis_id": "tmpXXXX",
  "statistics": {
    "total_packets": 1250,
    "total_bytes": 524288,
    "duration_seconds": 45.2,
    "protocol_distribution": {
      "TCP": 800,
      "UDP": 350,
      "ICMP": 100
    }
  },
  "issues": {
    "total": 3,
    "critical": 1,
    "warnings": 2,
    "details": [
      {
        "category": "TCP",
        "severity": "critical",
        "title": "TCP Reset detected",
        "description": "...",
        "suggested_fix": "..."
      }
    ]
  },
  "traffic_flow": [
    {
      "source": "192.168.1.10",
      "destination": "8.8.8.8",
      "packet_count": 450
    }
  ]
}
```

### `GET /api/export/{analysis_id}/{format}`
Export analysis results

**Formats**: `json`, `csv-stats`, `csv-packets`, `html`

**Example**:
```bash
curl http://localhost:8000/api/export/tmpXXXX/json > report.json
curl http://localhost:8000/api/export/tmpXXXX/html > report.html
```

### `GET /api/health`
Health check endpoint

---

## 📊 Detection Patterns

### TCP Issues
- **Retransmissions**: Same sequence number appears twice
- **Resets**: TCP RST flag detected
- **Unclosed Connections**: No FIN after many packets

### DNS Issues
- **Failures**: Non-zero response code (NXDOMAIN, Server Failure, etc.)
- **Timeouts**: DNS query without response

### SSL/TLS Issues
- **Handshake Failure**: RST on port 443 with few packets
- **Invalid Certificate**: Connection reset early in handshake

### Latency Issues
- **High Gaps**: >1 second between consecutive packets
- **Slow Response**: Long inter-packet delays

### Packet Loss
- **Out-of-Order**: TCP sequence numbers decrease
- **Missing ACKs**: Expected ACK not received

---

## 🐳 Deployment Options

### Local Docker (Development)
```bash
docker-compose up
```
- Access at `http://localhost:8000`
- Live editing (volumes mounted)
- Perfect for testing

### Cloud Deployment (Railway.app)

1. **Create Railway account** (free tier available)
   ```bash
   npm i -g @railway/cli
   railway login
   ```

2. **Deploy from project directory**
   ```bash
   railway init
   railway up
   ```

3. **Railway auto-deploys** from `Dockerfile`

### Cloud Deployment (Render.com)

1. **Push to GitHub**
   ```bash
   git push origin main
   ```

2. **Connect to Render**:
   - New → Web Service
   - Select GitHub repo
   - Build command: (auto-detected)
   - Start command: `uvicorn api.main:app --host 0.0.0.0 --port 8000`

3. **Render deploys automatically**

---

## 📋 System Requirements

### Minimum
- CPU: 1 Core
- RAM: 512 MB
- Storage: 100 MB

### Recommended
- CPU: 2+ Cores
- RAM: 2 GB
- Storage: 1 GB (for upload cache)

### Docker Requirements
- Docker 20.10+
- Docker Compose 1.29+

---

## 🔧 Configuration

### File Upload Limits
Edit `api/main.py`:
```python
MAX_SIZE = 50 * 1024 * 1024  # Change to desired size (bytes)
```

### API Port
In `docker-compose.yml`:
```yaml
ports:
  - "8000:8000"  # Change left number for custom port
```

---

## 🧪 Testing

### Test with Sample PCAP
```bash
# Generate sample PCAP with tcpdump
sudo tcpdump -i eth0 -w sample.pcap -c 100

# Or download public sample
wget https://www.wireshark.org/download/sample-capture-files/
```

### Manual API Testing
```bash
# Analyze file
curl -F "file=@sample.pcap" http://localhost:8000/api/analyze > result.json

# Export formats
curl http://localhost:8000/api/export/{id}/json
curl http://localhost:8000/api/export/{id}/html
```

---

## 🚨 Troubleshooting

### "Failed to parse PCAP file"
- Ensure file is valid `.pcap` or `.pcapng`
- File might be corrupted
- Try with a different PCAP file

### "File too large"
- Maximum is 50MB for MVP
- Edit `MAX_SIZE` in `api/main.py` to increase

### Port 8000 already in use
```bash
# Find process using port
lsof -i :8000

# Kill it
kill -9 <PID>

# Or use different port
docker-compose down
# Edit docker-compose.yml ports
docker-compose up
```

### Library import errors
```bash
# Reinstall dependencies
pip install --upgrade -r requirements.txt

# Clear pip cache if needed
pip cache purge
```

---

## 📝 License

MIT License - Use freely for personal and commercial projects

---

## 🙏 Acknowledgments

Built with:
- **Scapy**: Packet parsing and network protocols
- **FastAPI**: Modern async Python web framework
- **Uvicorn**: ASGI server
- **Docker**: Containerization

Inspired by professional tools like Wireshark, with a focus on:
- Accessibility for beginners
- Power for experts
- Clear explanations
- Automated issue detection

---

## 📞 Support

For issues, questions, or contributions:
1. Check the Troubleshooting section
2. Review API documentation
3. Verify system requirements

---

## 🎯 Roadmap

### Phase 1 (Current - MVP)
- ✅ PCAP parsing
- ✅ Basic issue detection
- ✅ Beginner & Expert modes
- ✅ Export functionality

### Phase 2 (Next)
- Real-time WebSocket updates for large files
- Machine learning anomaly detection
- PDF reports with charts
- Database for analysis history
- User authentication

### Phase 3 (Future)
- Live traffic capture (tcpdump integration)
- Geo-location mapping
- Performance profiling
- Custom detection rules UI
- REST API authentication & rate limiting

---

**Enjoy analyzing network packets! 🚀**

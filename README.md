# 🛡️ Project Fenrir - Network Threat Monitor

A simple network threat monitoring system that watches your network for suspicious activity and shows attacks on a world map.

## What it does

- **Network Sniffing** - Captures network packets in real-time
- **Threat Detection** - Uses machine learning to spot unusual traffic
- **Honeypot Monitoring** - Watches common ports like SSH (22) and HTTP (80)
- **World Map Visualization** - Shows attacks on a 3D map
- **Threat Database** - Stores all detected threats
- **Web Dashboard** - Nice looking interface with Streamlit

## Quick Start

### What you need

- Python 3.10 or newer
- Admin rights (for packet capture)
- Npcap on Windows (install from https://npcap.com/)

### Installation

```bash
git clone https://github.com/yourusername/project-fenrir.git
cd project-fenrir
pip install -r requirements.txt
```

### How to run

**Easy way (Windows):**
```bash
# Run as administrator
start_dashboard.bat
```

**Manual way:**
```bash
# Terminal 1 (as admin)
python main.py

# Terminal 2
streamlit run app.py
```

Then open http://localhost:8501 in your browser.

## How it works

1. **NetworkEye** captures network packets using Scapy
2. **ThreatDetector** analyzes packets with Isolation Forest ML
3. **GhostPort** watches for connection attempts to honeypot ports
4. All threats are saved to **ThreatDatabase** (SQLite)
5. **Streamlit Dashboard** shows everything in real-time

## Project Structure

```
project-fenrir/
├── core/                   # Main modules
│   ├── config.py          # Settings management
│   ├── database.py        # Database operations
│   ├── geoip.py           # IP location lookup
│   ├── honeypot.py        # Honeypot functionality
│   ├── logger.py          # Logging system
│   ├── ml_logic.py        # Machine learning stuff
│   └── sniffer.py         # Packet capture
├── tests/                 # Unit tests
├── config.yaml            # Configuration file
├── main.py                # Main program
├── app.py                 # Web dashboard
└── requirements.txt       # Python packages
```

## Configuration

Edit `config.yaml` to change settings:

```yaml
# Honeypot ports to monitor
honeypot:
  ports: [22, 80, 443, 3389]  # SSH, HTTP, HTTPS, RDP

# Machine learning settings
ml:
  baseline_size: 1000          # Training packets
  contamination: 0.1           # Anomaly level

# Dashboard settings
dashboard:
  auto_refresh_seconds: 3      # Update frequency
```

## Using the Dashboard

1. Click "🚀 Start Monitoring" in the sidebar
2. Watch the metrics: Threat Score, Total Threats, Critical Threats
3. See attacks on the 3D world map
4. Check the recent incidents table
5. Monitor system status indicators

## Security Notes

- ⚠️ Needs admin rights for packet capture
- 🔒 Make sure honeypot ports aren't used by real services
- 🚫 Don't use in production without testing
- 📝 Logs may contain sensitive network data

## Troubleshooting

| Problem | Solution |
|---------|----------|
| Permission denied | Run as administrator |
| Npcap not found | Install from https://npcap.com/ |
| Port already in use | Change ports in config.yaml |
| No data on map | Wait for threats or check logs |

## Testing

```bash
# Run tests
python -m pytest tests/ -v

# With coverage
python -m pytest tests/ --cov=core
```

## Contributing

1. Fork the project
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## License

MIT License - see LICENSE file for details.

## Disclaimer

This tool is for educational use and legitimate network monitoring only. Don't use it for unauthorized network access.

---

**Made with ❤️ for network security**

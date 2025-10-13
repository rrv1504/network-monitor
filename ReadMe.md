# 🔍 AI-Powered Network Monitoring System

[![Python Version](https://img.shields.io/badge/python-3.7+-blue.svg)](https://www.python.org/downloads/)
[![Flask Version](https://img.shields.io/badge/flask-2.3+-green.svg)](https://flask.palletsprojects.com/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-active-success.svg)]()

> A modern, AI-powered network monitoring tool with real-time packet analysis, machine learning-based anomaly detection, and an intelligent chatbot interface powered by Google Gemini AI.

![Dashboard Preview](https://via.placeholder.com/800x400/667eea/ffffff?text=Network+Monitor+Dashboard)

## 📋 Table of Contents

- [Features](#-features)
- [Demo](#-demo)
- [Technology Stack](#-technology-stack)
- [Architecture](#-architecture)
- [Installation](#-installation)
- [Usage](#-usage)
- [Configuration](#-configuration)
- [API Documentation](#-api-documentation)
- [Screenshots](#-screenshots)
- [Contributing](#-contributing)
- [Troubleshooting](#-troubleshooting)
- [License](#-license)
- [Authors](#-authors)
- [Acknowledgments](#-acknowledgments)

## ✨ Features

### Core Capabilities

- 🌐 **Real-Time Packet Capture** - Monitor network traffic using Scapy
- 📊 **Live Dashboard** - Interactive web interface with real-time updates
- 🤖 **AI Chatbot** - Natural language queries powered by Google Gemini
- 🔍 **Anomaly Detection** - Machine learning-based threat identification
- 📈 **Data Visualization** - Interactive charts and graphs using Chart.js
- ⚡ **WebSocket Updates** - Sub-second latency for metric updates
- 📱 **Responsive Design** - Works on desktop, tablet, and mobile

### Metrics Tracked

- **Bandwidth** - Real-time network throughput in Mbps
- **Latency** - Average packet delay in milliseconds
- **Packet Loss** - Estimated percentage of dropped packets
- **Protocol Distribution** - TCP, UDP, and other protocol breakdown
- **Top Talkers** - Most active IP addresses by packet count
- **Anomalies** - Unusual traffic patterns detected by ML

### AI Assistant Features

- 💬 Natural language query interface
- 🎯 Context-aware responses based on live data
- 🚨 Proactive alerts for network issues
- 📚 Explains technical concepts in simple terms
- ⚡ Quick question buttons for common queries

## 🎬 Demo

### Quick Start

```bash
# Clone the repository
git clone https://github.com/yourusername/network-monitor.git
cd network-monitor

# Install dependencies
pip install -r requirements.txt

# Set API key (optional - for AI features)
export GEMINI_API_KEY="your-api-key-here"

# Run with admin privileges
sudo python3 app.py

# Open browser
http://localhost:5000
```

### Sample Interactions

**User:** "What is my current bandwidth?"  
**AI:** "Your current bandwidth is **2.45 Mbps**. This is relatively moderate usage."

**User:** "Are there any security concerns?"  
**AI:** "I've detected **8 anomalous packets** in recent traffic. Your packet loss is at **1.2%** which is acceptable."

## 🛠 Technology Stack

### Backend

| Technology | Version | Purpose |
|------------|---------|---------|
| Python | 3.7+ | Core programming language |
| Flask | 2.3+ | Web framework |
| Flask-SocketIO | 5.3+ | Real-time communication |
| Scapy | 2.5+ | Packet capture and analysis |
| scikit-learn | 1.3+ | Machine learning (Isolation Forest) |
| NumPy | 1.24+ | Numerical computations |
| Google Generative AI | Latest | AI chatbot (Gemini) |

### Frontend

| Technology | Version | Purpose |
|------------|---------|---------|
| HTML5 | - | Structure |
| CSS3 | - | Styling |
| JavaScript (ES6+) | - | Client-side logic |
| Socket.IO Client | 4.5+ | WebSocket connection |
| Chart.js | 3.9+ | Data visualization |

## 🏗 Architecture

```
┌─────────────────────────────────────────────────┐
│           Client Browser (Frontend)              │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐      │
│  │Dashboard │  │ Chat UI  │  │ Charts   │      │
│  └──────────┘  └──────────┘  └──────────┘      │
└─────────────────────────────────────────────────┘
                      ↕ HTTP/WebSocket
┌─────────────────────────────────────────────────┐
│         Flask Backend (Application Layer)        │
│  ┌──────────────────────────────────────────┐  │
│  │      NetworkMonitor Class                 │  │
│  │  • Packet Processing                      │  │
│  │  • Metrics Calculation                    │  │
│  │  • Anomaly Detection (Isolation Forest)  │  │
│  │  • AI Query Processing (Gemini)          │  │
│  └──────────────────────────────────────────┘  │
└─────────────────────────────────────────────────┘
                      ↕ Raw Packets
            ┌─────────────────────┐
            │  Network Interface  │
            │   (eth0/wlan0)      │
            └─────────────────────┘
```

## 📦 Installation

### Prerequisites

- **Operating System:** Windows 10+, Linux (Ubuntu 20.04+), macOS 11+
- **Python:** Version 3.7 or higher
- **Network Access:** Ethernet or WiFi adapter
- **Privileges:** Administrator (Windows) or root (Linux/Mac)
- **Internet:** Required for AI features

### Step 1: Clone Repository

```bash
git clone https://github.com/yourusername/network-monitor.git
cd network-monitor
```

### Step 2: Create Virtual Environment (Recommended)

```bash
# Create virtual environment
python -m venv venv

# Activate virtual environment
# Windows
venv\Scripts\activate

# Linux/Mac
source venv/bin/activate
```

### Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

**requirements.txt:**
```txt
flask==2.3.3
flask-socketio==5.3.4
flask-cors==4.0.0
scapy==2.5.0
scikit-learn==1.3.0
numpy==1.24.3
google-generativeai==0.3.1
```

### Step 4: Configure Environment Variables

```bash
# Linux/Mac
export GEMINI_API_KEY="your-gemini-api-key-here"

# Windows PowerShell
$env:GEMINI_API_KEY="your-gemini-api-key-here"

# Windows Command Prompt
set GEMINI_API_KEY=your-gemini-api-key-here
```

**Get a Gemini API Key:**
1. Visit https://ai.google.dev/
2. Click "Get API Key"
3. Create new project and generate key
4. Copy and use in environment variable

### Step 5: Project Structure

```
network-monitor/
├── app.py                 # Main Flask application
├── templates/
│   └── index.html        # Frontend dashboard
├── requirements.txt      # Python dependencies
├── README.md            # This file
└── LICENSE              # License file
```

## 🚀 Usage

### Running the Application

**Linux/Mac:**
```bash
sudo python3 app.py
```

**Windows (Run PowerShell as Administrator):**
```bash
python app.py
```

### Accessing the Dashboard

Open your browser and navigate to:
```
http://localhost:5000
```

### Basic Operations

1. **Start Monitoring**
   - Click "Start Monitoring" button
   - Packet capture begins immediately
   - Dashboard updates every 2 seconds

2. **View Metrics**
   - Bandwidth, packets, latency displayed on cards
   - Charts show bandwidth over time
   - Protocol distribution and top talkers listed

3. **Ask AI Questions**
   - Type question in chat input
   - Use quick question buttons
   - Get contextual responses

4. **Stop Monitoring**
   - Click "Stop" button
   - Packet capture halts
   - Current metrics remain displayed

5. **Export Data**
   - Click "📊 Export" button
   - JSON file downloads with metrics
   - Includes timestamp and bandwidth history

### Keyboard Shortcuts

| Shortcut | Action |
|----------|--------|
| `Ctrl + K` | Focus chat input |
| `Ctrl + E` | Export data |
| `Enter` | Send chat message |

### Sample Queries

Try asking the AI assistant:

- "What is my current bandwidth?"
- "Give me a network summary"
- "Are there any security concerns?"
- "Explain protocol distribution"
- "Show me top talkers"
- "What are these anomalies?"
- "Is my network healthy?"
- "What's causing high latency?"

## ⚙️ Configuration

### Environment Variables

| Variable | Description | Default | Required |
|----------|-------------|---------|----------|
| `GEMINI_API_KEY` | Google Gemini API key | None | No (fallback mode) |
| `FLASK_DEBUG` | Debug mode | False | No |
| `FLASK_PORT` | Server port | 5000 | No |

### Application Settings

Edit `app.py` to customize:

```python
# Maximum packets to store in memory
max_packets = 1000  # Default: 1000

# WebSocket update interval (seconds)
update_interval = 2  # Default: 2

# Anomaly detection sensitivity
contamination = 0.1  # Default: 0.1 (10%)

# Chart data points
max_chart_points = 30  # Default: 30
```

### Network Interface Selection

By default, Scapy captures on all interfaces. To specify:

```python
# In app.py, modify start_sniffing call
monitor.start_sniffing(interface='eth0')  # Linux
monitor.start_sniffing(interface='en0')   # Mac
```

## 📚 API Documentation

### REST Endpoints

#### Start Monitoring
```http
POST /api/start
```
**Response:**
```json
{
  "status": "success",
  "message": "Packet capture started"
}
```

#### Stop Monitoring
```http
POST /api/stop
```
**Response:**
```json
{
  "status": "success",
  "message": "Packet capture stopped"
}
```

#### Get Metrics
```http
GET /api/metrics
```
**Response:**
```json
{
  "uptime": 120.5,
  "total_packets": 1247,
  "total_bytes": 1048576,
  "bandwidth_mbps": 2.45,
  "avg_latency_ms": 12.5,
  "packet_loss_pct": 0.8,
  "protocols": [
    {"protocol": "TCP", "count": 1143, "percentage": 91.7},
    {"protocol": "UDP", "count": 104, "percentage": 8.3}
  ],
  "top_talkers": [
    {"ip": "192.168.1.100", "count": 523}
  ],
  "anomalies_detected": 8,
  "is_sniffing": true
}
```

#### Chat Query
```http
POST /api/chat
Content-Type: application/json

{
  "message": "What is my bandwidth?"
}
```
**Response:**
```json
{
  "response": "Your current bandwidth is 2.45 Mbps..."
}
```

#### Get Status
```http
GET /api/status
```
**Response:**
```json
{
  "is_sniffing": true
}
```

### WebSocket Events

#### Client → Server

- `connect` - Establish connection
- `request_status` - Request current status
- `disconnect` - Close connection

#### Server → Client

- `connection_response` - Connection acknowledged
- `metrics_update` - New metrics available (every 2s)
- `status_update` - Monitoring status changed
- `error` - Error notification

## 📸 Screenshots

### Dashboard Overview
![Dashboard](https://via.placeholder.com/800x500/667eea/ffffff?text=Dashboard+Overview)

### AI Chat Interface
![Chat](https://via.placeholder.com/800x500/667eea/ffffff?text=AI+Chat+Interface)

### Metrics Visualization
![Charts](https://via.placeholder.com/800x500/667eea/ffffff?text=Charts+and+Metrics)

## 🤝 Contributing

Contributions are welcome! Please follow these steps:

1. **Fork the repository**
2. **Create a feature branch**
   ```bash
   git checkout -b feature/amazing-feature
   ```
3. **Commit your changes**
   ```bash
   git commit -m 'Add amazing feature'
   ```
4. **Push to the branch**
   ```bash
   git push origin feature/amazing-feature
   ```
5. **Open a Pull Request**

### Coding Standards

- Follow PEP 8 for Python code
- Use meaningful variable names
- Add docstrings to functions
- Include comments for complex logic
- Write unit tests for new features

### Bug Reports

Please include:
- Operating system and version
- Python version
- Steps to reproduce
- Expected vs actual behavior
- Error messages/logs

## 🐛 Troubleshooting

### Common Issues

**Issue: "Permission denied" error when starting**

**Solution:**
```bash
# Linux/Mac - Run with sudo
sudo python3 app.py

# Windows - Run PowerShell as Administrator
```

---

**Issue: "No module named 'scapy'" error**

**Solution:**
```bash
pip install scapy
# If still fails, try:
pip install --upgrade scapy
```

---

**Issue: Gemini API returns 404 error**

**Solution:**
The system will automatically fallback to rule-based processing. Check:
1. API key is correct
2. Internet connection is active
3. Model names are current (code auto-updates)

---

**Issue: No packets captured**

**Solution:**
1. Check network interface is active
2. Try specifying interface: `interface='eth0'`
3. Verify firewall allows packet capture
4. Ensure running with admin/root privileges

---

**Issue: Dashboard not loading**

**Solution:**
1. Check Flask is running: `http://localhost:5000`
2. Clear browser cache
3. Check browser console for errors
4. Verify templates/index.html exists

---

**Issue: WebSocket disconnects frequently**

**Solution:**
1. Check network stability
2. Disable VPN if active
3. Try increasing timeout in Socket.IO config
4. Check firewall settings

### Debug Mode

Enable debug logging:

```python
# In app.py
app.config['DEBUG'] = True
socketio.run(app, debug=True)
```

### Performance Issues

If experiencing slowdowns:

1. **Reduce packet buffer size**
   ```python
   max_packets = 500  # Reduce from 1000
   ```

2. **Increase update interval**
   ```python
   time.sleep(5)  # Increase from 2 seconds
   ```

3. **Limit chart data points**
   ```javascript
   if (bandwidthData.length > 20) {  // Reduce from 30
   ```

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

```
MIT License

Copyright (c) 2025 [Your Name]

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
```

## 👥 Authors

- **Your Name** - *Initial work* - [YourGitHub](https://github.com/yourusername)

## 🙏 Acknowledgments

- **Scapy** - Powerful packet manipulation library
- **Flask** - Lightweight and flexible web framework
- **Google Gemini** - State-of-the-art AI language model
- **Chart.js** - Beautiful and simple charting library
- **Socket.IO** - Real-time communication framework
- **scikit-learn** - Machine learning library

## 📞 Support

- **Documentation:** [Wiki](https://github.com/yourusername/network-monitor/wiki)
- **Issues:** [GitHub Issues](https://github.com/yourusername/network-monitor/issues)
- **Discussions:** [GitHub Discussions](https://github.com/yourusername/network-monitor/discussions)

## 🗺️ Roadmap

### Version 1.1 (Coming Soon)
- [ ] Database integration for historical data
- [ ] User authentication and authorization
- [ ] Email/SMS alert system
- [ ] Enhanced visualizations
- [ ] Mobile app

### Version 2.0 (Future)
- [ ] Multi-interface support
- [ ] Deep packet inspection
- [ ] Predictive analytics
- [ ] Advanced security features
- [ ] API for third-party integration

## 📊 Statistics

![GitHub stars](https://img.shields.io/github/stars/yourusername/network-monitor?style=social)
![GitHub forks](https://img.shields.io/github/forks/yourusername/network-monitor?style=social)
![GitHub issues](https://img.shields.io/github/issues/yourusername/network-monitor)
![GitHub pull requests](https://img.shields.io/github/issues-pr/yourusername/network-monitor)

---

<div align="center">
  <p>Made with ❤️ by developers for developers</p>
  <p>⭐ Star this repo if you find it helpful!</p>
</div>
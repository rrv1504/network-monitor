# Network Monitoring Dashboard

A real-time network monitoring system with an interactive chatbot interface for querying network metrics, detecting anomalies, and visualizing traffic patterns.

## Features

- **Real-time Packet Capture**: Monitor network traffic using Scapy
- **Interactive Dashboard**: Modern web interface with live metrics and charts
- **Chatbot Interface**: Natural language queries about network status
- **Anomaly Detection**: ML-based detection using Isolation Forest
- **WebSocket Support**: Real-time updates via Socket.IO
- **Traffic Analysis**: Protocol distribution, top talkers, bandwidth monitoring

## Architecture

The project consists of three main components:

1. **Frontend** (`templates/index.html`): Web dashboard with real-time visualizations
2. **Flask Backend** (`app.py`): REST API and WebSocket server
3. **CLI Tool** (`terminal/network_monitor_chatbot.py`): Standalone command-line interface

## Requirements

```
flask
flask-socketio
flask-cors
scapy
scikit-learn
numpy
```

Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Web Dashboard

1. Start the Flask server:
```bash
sudo python app.py
```
*Note: Requires sudo/admin privileges for packet capture*

2. Open your browser to `http://localhost:5000`

3. Click "Start Monitoring" to begin capturing packets

4. View real-time metrics and ask questions in the chat interface

### Command Line Interface

Run the standalone CLI tool:
```bash
sudo python terminal/network_monitor_chatbot.py
```

Available commands:
- `bandwidth` - Check current bandwidth usage
- `latency` - View average latency
- `protocols` - See protocol distribution
- `top talkers` - List most active IPs
- `anomalies` - Detect suspicious traffic
- `summary` - Get complete network overview
- `help` - Show all available commands
- `stop` - Exit the chatbot

## Metrics Tracked

- **Bandwidth**: Real-time throughput in Mbps
- **Latency**: Average packet inter-arrival time
- **Packet Loss**: Estimated loss percentage
- **Protocols**: TCP/UDP/Other distribution
- **Top Talkers**: Most active source IPs
- **Anomalies**: ML-detected unusual traffic patterns

## API Endpoints

- `POST /api/start` - Start packet capture
- `POST /api/stop` - Stop packet capture
- `GET /api/metrics` - Get current metrics
- `GET /api/status` - Check monitoring status
- `POST /api/chat` - Send chatbot query

## WebSocket Events

- `metrics_update` - Periodic metric broadcasts (every 2 seconds)
- `status_update` - Monitoring status changes
- `error` - Error notifications

## Security Considerations

- Requires elevated privileges for packet capture
- Run in controlled environments only
- Review captured data handling for compliance
- Implement authentication for production use

## Limitations

- Packet loss estimation is simplified (not using sequence numbers)
- Anomaly detection requires minimum 50 packets
- Performance depends on network traffic volume
- Browser storage APIs (localStorage) are not used per platform constraints

## Troubleshooting

**Permission Denied**: Run with sudo/administrator privileges
```bash
sudo python app.py
```

**No packets captured**: Check network interface selection
```python
monitor.start_sniffing(interface='eth0')  # Specify interface
```

**WebSocket connection fails**: Ensure port 5000 is not blocked by firewall

## License

This project is for educational purposes. Ensure compliance with local network monitoring regulations.
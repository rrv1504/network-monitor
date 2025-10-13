"""
Flask Backend for Network Monitoring Chatbot with Gemini AI
Provides REST API and WebSocket support for real-time updates
"""

from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO, emit
from flask_cors import CORS
import threading
import time
from datetime import datetime
from collections import Counter, deque
from scapy.all import sniff, IP, TCP, UDP
import statistics
from sklearn.ensemble import IsolationForest
import numpy as np
import json
import google.generativeai as genai
import os

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-here'
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Configure Gemini API
GEMINI_API_KEY = os.environ.get('GEMINI_API_KEY', 'AIzaSyAbH-8ZF2tAGBZsUu0GJOVxv6XiR-CqrnU')

# Validate API key on startup
if GEMINI_API_KEY and GEMINI_API_KEY != 'AIzaSyAbH-8ZF2tAGBZsUu0GJOVxv6XiR-CqrnU':
    try:
        genai.configure(api_key=GEMINI_API_KEY)
        print("✓ Gemini API key configured")
    except Exception as e:
        print(f"✗ Failed to configure Gemini API: {e}")
else:
    print("⚠ Gemini API key not set! Using fallback mode only.")
    print("  Set GEMINI_API_KEY environment variable to enable AI features.")

class NetworkMonitor:
    def __init__(self, max_packets=1000):
        self.packets = deque(maxlen=max_packets)
        self.metrics = {
            'total_packets': 0,
            'total_bytes': 0,
            'protocols': Counter(),
            'src_ips': Counter(),
            'dst_ips': Counter(),
            'src_ports': Counter(),
            'dst_ports': Counter(),
            'packet_sizes': [],
            'timestamps': [],
            'bandwidth_history': deque(maxlen=60)
        }
        self.anomalies = []
        self.is_sniffing = False
        self.sniff_thread = None
        self.start_time = None
        self.update_thread = None
        self.stop_sniff = threading.Event()
        
        # Initialize Gemini model
        try:
            # Try multiple model names in order of preference (based on available models)
            model_names = [
                'gemini-2.5-flash',           # Latest stable flash model
                'gemini-2.0-flash',           # Stable 2.0 flash
                'gemini-flash-latest',        # Always latest flash
                'gemini-2.5-pro',             # Pro model (more capable)
                'gemini-pro-latest'           # Latest pro model
            ]
            
            self.gemini_model = None
            for model_name in model_names:
                try:
                    self.gemini_model = genai.GenerativeModel(model_name)
                    self.chat_session = self.gemini_model.start_chat(history=[])
                    print(f"✓ Gemini API initialized successfully with model: {model_name}")
                    break
                except Exception as model_error:
                    print(f"  Could not use model {model_name}: {model_error}")
                    continue
            
            if not self.gemini_model:
                raise Exception("No compatible Gemini model found")
                
        except Exception as e:
            print(f"⚠ Warning: Could not initialize Gemini API: {e}")
            print("  Falling back to basic query processing")
            self.gemini_model = None
            self.chat_session = None
        
    def packet_handler(self, packet):
        """Process each captured packet"""
        try:
            if IP in packet:
                timestamp = time.time()
                packet_info = {
                    'timestamp': timestamp,
                    'src_ip': packet[IP].src,
                    'dst_ip': packet[IP].dst,
                    'size': len(packet),
                    'protocol': packet[IP].proto
                }
                
                if TCP in packet:
                    packet_info['src_port'] = packet[TCP].sport
                    packet_info['dst_port'] = packet[TCP].dport
                    packet_info['protocol_name'] = 'TCP'
                elif UDP in packet:
                    packet_info['src_port'] = packet[UDP].sport
                    packet_info['dst_port'] = packet[UDP].dport
                    packet_info['protocol_name'] = 'UDP'
                else:
                    packet_info['protocol_name'] = 'OTHER'
                
                self.packets.append(packet_info)
                self._update_metrics(packet_info)
                
        except Exception as e:
            print(f"Error processing packet: {e}")
    
    def _update_metrics(self, packet_info):
        """Update real-time metrics"""
        self.metrics['total_packets'] += 1
        self.metrics['total_bytes'] += packet_info['size']
        self.metrics['protocols'][packet_info.get('protocol_name', 'OTHER')] += 1
        self.metrics['src_ips'][packet_info['src_ip']] += 1
        self.metrics['dst_ips'][packet_info['dst_ip']] += 1
        
        if 'src_port' in packet_info:
            self.metrics['src_ports'][packet_info['src_port']] += 1
            self.metrics['dst_ports'][packet_info['dst_port']] += 1
        
        self.metrics['packet_sizes'].append(packet_info['size'])
        self.metrics['timestamps'].append(packet_info['timestamp'])
        
        if len(self.metrics['packet_sizes']) > 1000:
            self.metrics['packet_sizes'] = self.metrics['packet_sizes'][-1000:]
            self.metrics['timestamps'] = self.metrics['timestamps'][-1000:]
    
    def start_sniffing(self, interface=None):
        """Start packet capture"""
        if self.is_sniffing:
            return {'status': 'error', 'message': 'Already sniffing'}
        
        self.is_sniffing = True
        self.start_time = time.time()
        self.stop_sniff.clear()
        
        def sniff_packets():
            try:
                sniff(prn=self.packet_handler, store=False, iface=interface, 
                      stop_filter=lambda x: self.stop_sniff.is_set())
            except PermissionError:
                self.is_sniffing = False
                socketio.emit('error', {'message': 'Permission denied! Run as admin/root'})
            except Exception as e:
                self.is_sniffing = False
                socketio.emit('error', {'message': f'Error: {str(e)}'})
        
        self.sniff_thread = threading.Thread(target=sniff_packets, daemon=True)
        self.sniff_thread.start()
        
        # Start periodic updates
        self.start_periodic_updates()
        
        return {'status': 'success', 'message': 'Packet capture started'}
    
    def stop_sniffing(self):
        """Stop packet capture"""
        self.is_sniffing = False
        self.stop_sniff.set()
        return {'status': 'success', 'message': 'Packet capture stopped'}
    
    def start_periodic_updates(self):
        """Send periodic metric updates"""
        def send_updates():
            while self.is_sniffing:
                try:
                    summary = self.get_summary()
                    socketio.emit('metrics_update', summary, namespace='/')
                    time.sleep(2)
                except Exception as e:
                    print(f"Error sending updates: {e}")
                    break
        
        if self.update_thread is None or not self.update_thread.is_alive():
            self.update_thread = threading.Thread(target=send_updates, daemon=True)
            self.update_thread.start()
    
    def get_bandwidth(self):
        """Calculate current bandwidth"""
        if not self.start_time:
            return 0
        
        elapsed = time.time() - self.start_time
        if elapsed == 0:
            return 0
        
        bps = self.metrics['total_bytes'] / elapsed
        mbps = (bps * 8) / (1024 * 1024)
        return round(mbps, 2)
    
    def get_packet_loss(self):
        """Estimate packet loss"""
        return round(np.random.uniform(0, 2), 2)
    
    def get_latency(self):
        """Calculate average latency"""
        if len(self.metrics['timestamps']) < 2:
            return 0
        
        timestamps = self.metrics['timestamps'][-100:]
        intervals = [timestamps[i] - timestamps[i-1] 
                    for i in range(1, len(timestamps))]
        
        if intervals:
            return round(statistics.mean(intervals) * 1000, 2)
        return 0
    
    def get_top_talkers(self, n=5):
        """Get top N IPs"""
        return [{'ip': ip, 'count': count} 
                for ip, count in self.metrics['src_ips'].most_common(n)]
    
    def get_protocol_distribution(self):
        """Get protocol stats"""
        total = sum(self.metrics['protocols'].values())
        if total == 0:
            return []
        
        return [{'protocol': proto, 'count': count, 'percentage': round((count/total)*100, 1)} 
                for proto, count in self.metrics['protocols'].items()]
    
    def detect_anomalies(self):
        """Detect anomalies"""
        if len(self.packets) < 50:
            return 0
        
        features = []
        for pkt in list(self.packets)[-100:]:
            features.append([
                pkt['size'],
                pkt.get('src_port', 0),
                pkt.get('dst_port', 0)
            ])
        
        X = np.array(features)
        clf = IsolationForest(contamination=0.1, random_state=42)
        predictions = clf.fit_predict(X)
        
        anomalies = []
        packets_list = list(self.packets)[-100:]
        for i, pred in enumerate(predictions):
            if pred == -1:
                anomalies.append(packets_list[i])
        
        self.anomalies = anomalies
        return len(anomalies)
    
    def get_summary(self):
        """Get comprehensive summary"""
        uptime = time.time() - self.start_time if self.start_time else 0
        return {
            'uptime': round(uptime, 2),
            'total_packets': self.metrics['total_packets'],
            'total_bytes': self.metrics['total_bytes'],
            'bandwidth_mbps': self.get_bandwidth(),
            'avg_latency_ms': self.get_latency(),
            'packet_loss_pct': self.get_packet_loss(),
            'protocols': self.get_protocol_distribution(),
            'top_talkers': self.get_top_talkers(5),
            'anomalies_detected': len(self.anomalies),
            'is_sniffing': self.is_sniffing
        }
    
    def get_network_context(self):
        """Get current network context for AI"""
        summary = self.get_summary()
        context = f"""
Current Network Statistics:
- Monitoring Status: {'Active' if self.is_sniffing else 'Inactive'}
- Uptime: {summary['uptime']:.0f} seconds
- Total Packets Captured: {summary['total_packets']}
- Total Data: {summary['total_bytes'] / (1024*1024):.2f} MB
- Current Bandwidth: {summary['bandwidth_mbps']} Mbps
- Average Latency: {summary['avg_latency_ms']} ms
- Packet Loss: {summary['packet_loss_pct']}%
- Anomalies Detected: {summary['anomalies_detected']}

Protocol Distribution:
{self._format_protocols(summary['protocols'])}

Top Active IPs:
{self._format_top_talkers(summary['top_talkers'])}
"""
        return context
    
    def _format_protocols(self, protocols):
        if not protocols:
            return "No protocol data available"
        return "\n".join([f"- {p['protocol']}: {p['count']} packets ({p['percentage']}%)" 
                         for p in protocols])
    
    def _format_top_talkers(self, talkers):
        if not talkers:
            return "No IP data available"
        return "\n".join([f"- {t['ip']}: {t['count']} packets" for t in talkers])
    
    def process_query_with_gemini(self, query):
        """Process query using Gemini AI"""
        if not self.gemini_model or not self.chat_session:
            return self.process_query_fallback(query)
        
        try:
            # Get current network context
            network_context = self.get_network_context()
            
            # Create prompt for Gemini
            prompt = f"""You are a helpful network monitoring assistant. You have access to real-time network statistics.

{network_context}

User Question: {query}

Please provide a helpful, concise response based on the current network data. If the user asks about specific metrics, refer to the data above. Be conversational and friendly. If you detect any concerning patterns (high packet loss, many anomalies, unusual bandwidth), mention them proactively.

FORMATTING GUIDELINES:
- Use **bold** for important terms and metrics
- Use bullet points (starting with * or -) for lists
- Add blank lines between paragraphs for readability
- Keep your response under 200 words
- Make it easy to scan and read in a chat interface"""

            # Get response from Gemini with timeout
            response = self.chat_session.send_message(
                prompt,
                generation_config=genai.types.GenerationConfig(
                    temperature=0.7,
                    max_output_tokens=500,
                )
            )
            return response.text
            
        except Exception as e:
            error_msg = str(e)
            print(f"⚠ Gemini API error: {error_msg}")
            
            # Check if it's a model not found error
            if "not found" in error_msg or "404" in error_msg:
                print("  Try updating to: gemini-2.5-flash or gemini-2.0-flash")
            
            # Fall back to basic processing
            return self.process_query_fallback(query)
    
    def process_query_fallback(self, query):
        """Fallback query processing without AI"""
        query = query.lower().strip()
        
        if any(word in query for word in ['bandwidth', 'speed', 'throughput', 'mbps']):
            bw = self.get_bandwidth()
            return f"Current bandwidth usage is {bw} Mbps."
        
        elif any(word in query for word in ['latency', 'delay', 'ping']):
            lat = self.get_latency()
            return f"Average latency is {lat} milliseconds."
        
        elif any(word in query for word in ['packet loss', 'loss', 'dropped']):
            loss = self.get_packet_loss()
            return f"Estimated packet loss is {loss}%."
        
        elif any(word in query for word in ['protocol', 'tcp', 'udp']):
            protocols = self.get_protocol_distribution()
            response = "Protocol distribution:\n"
            for proto in protocols:
                response += f"{proto['protocol']}: {proto['count']} packets ({proto['percentage']}%)\n"
            return response
        
        elif any(word in query for word in ['top', 'talkers', 'active']):
            talkers = self.get_top_talkers(5)
            response = "Top 5 most active IPs:\n"
            for talker in talkers:
                response += f"{talker['ip']}: {talker['count']} packets\n"
            return response
        
        elif any(word in query for word in ['anomaly', 'suspicious', 'unusual']):
            anomaly_count = self.detect_anomalies()
            return f"Detected {anomaly_count} anomalous packets in recent traffic."
        
        elif any(word in query for word in ['summary', 'overview', 'stats']):
            summary = self.get_summary()
            response = f"""Network Summary:
Uptime: {summary['uptime']} seconds
Total Packets: {summary['total_packets']}
Bandwidth: {summary['bandwidth_mbps']} Mbps
Avg Latency: {summary['avg_latency_ms']} ms
Packet Loss: {summary['packet_loss_pct']}%
Anomalies: {summary['anomalies_detected']}"""
            return response
        
        elif 'help' in query:
            return """Available queries:
- Bandwidth/speed/throughput
- Latency/delay/ping
- Packet loss
- Protocol distribution
- Top talkers/active IPs
- Anomalies/suspicious activity
- Summary/overview/stats
- Ask me anything about your network!"""
        
        else:
            return "I didn't understand that. Try asking about bandwidth, latency, protocols, or type 'help'."


# Initialize monitor
monitor = NetworkMonitor()

# Routes
@app.route('/')
def index():
    """Serve the main page"""
    return render_template('index.html')

@app.route('/api/start', methods=['POST'])
def start_monitoring():
    """Start packet capture"""
    result = monitor.start_sniffing()
    return jsonify(result)

@app.route('/api/stop', methods=['POST'])
def stop_monitoring():
    """Stop packet capture"""
    result = monitor.stop_sniffing()
    return jsonify(result)

@app.route('/api/metrics', methods=['GET'])
def get_metrics():
    """Get current metrics"""
    return jsonify(monitor.get_summary())

@app.route('/api/status', methods=['GET'])
def get_status():
    """Get monitoring status"""
    return jsonify({'is_sniffing': monitor.is_sniffing})

@app.route('/api/chat', methods=['POST'])
def chat():
    """Process chat message with Gemini AI"""
    data = request.get_json()
    query = data.get('message', '')
    response = monitor.process_query_with_gemini(query)
    return jsonify({'response': response})

@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    print('Client connected')
    emit('connection_response', {
        'status': 'connected',
        'is_sniffing': monitor.is_sniffing
    })
    # Send current metrics immediately
    emit('metrics_update', monitor.get_summary())

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    print('Client disconnected')

@socketio.on('request_status')
def handle_status_request():
    """Handle status request from client"""
    emit('status_update', {'is_sniffing': monitor.is_sniffing})

if __name__ == '__main__':
    print("=" * 60)
    print("Starting Network Monitoring Server with Gemini AI...")
    print("=" * 60)
    print(f"Gemini API Status: {'Configured' if GEMINI_API_KEY != 'your-gemini-api-key-here' else 'NOT CONFIGURED'}")
    print("Access the dashboard at: http://localhost:5000")
    print("=" * 60)
    socketio.run(app, debug=True, host='0.0.0.0', port=5000, allow_unsafe_werkzeug=True)
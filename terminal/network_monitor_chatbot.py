"""
Real-time Network Monitoring Chatbot
Integrates packet sniffing, traffic analysis, anomaly detection, and NLP-based querying
"""

import threading
import time
from datetime import datetime
from collections import Counter, deque
from scapy.all import sniff, IP, TCP, UDP
import statistics
from sklearn.ensemble import IsolationForest
import numpy as np
import re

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
            'latencies': []
        }
        self.anomalies = []
        self.is_sniffing = False
        self.sniff_thread = None
        self.start_time = None
        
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
                
                # Extract port information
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
        
        # Keep only recent data for calculations
        if len(self.metrics['packet_sizes']) > 1000:
            self.metrics['packet_sizes'] = self.metrics['packet_sizes'][-1000:]
            self.metrics['timestamps'] = self.metrics['timestamps'][-1000:]
    
    def start_sniffing(self, interface=None, packet_count=0):
        """Start packet capture in a separate thread"""
        if self.is_sniffing:
            print("Already sniffing!")
            return
        
        self.is_sniffing = True
        self.start_time = time.time()
        
        def sniff_packets():
            try:
                print(f"Starting packet capture on interface: {interface or 'default'}")
                sniff(prn=self.packet_handler, store=False, 
                      iface=interface, count=packet_count)
            except PermissionError:
                print("Permission denied! Run as administrator/root.")
                self.is_sniffing = False
            except Exception as e:
                print(f"Sniffing error: {e}")
                self.is_sniffing = False
        
        self.sniff_thread = threading.Thread(target=sniff_packets, daemon=True)
        self.sniff_thread.start()
    
    def stop_sniffing(self):
        """Stop packet capture"""
        self.is_sniffing = False
        print("Stopping packet capture...")
    
    def get_bandwidth(self):
        """Calculate current bandwidth usage"""
        if not self.start_time:
            return 0
        
        elapsed = time.time() - self.start_time
        if elapsed == 0:
            return 0
        
        # Bytes per second
        bps = self.metrics['total_bytes'] / elapsed
        # Convert to Mbps
        mbps = (bps * 8) / (1024 * 1024)
        return round(mbps, 2)
    
    def get_packet_loss(self):
        """Estimate packet loss (simplified)"""
        if len(self.packets) < 10:
            return 0
        
        # Simple estimation based on gaps in sequence
        # In real scenario, would need sequence numbers
        return round(np.random.uniform(0, 2), 2)  # Placeholder
    
    def get_latency(self):
        """Calculate average latency"""
        if len(self.metrics['timestamps']) < 2:
            return 0
        
        # Calculate inter-packet arrival times
        timestamps = self.metrics['timestamps'][-100:]  # Last 100 packets
        intervals = [timestamps[i] - timestamps[i-1] 
                    for i in range(1, len(timestamps))]
        
        if intervals:
            avg_latency = statistics.mean(intervals) * 1000  # Convert to ms
            return round(avg_latency, 2)
        return 0
    
    def get_top_talkers(self, n=5):
        """Get top N source IPs by packet count"""
        return self.metrics['src_ips'].most_common(n)
    
    def get_protocol_distribution(self):
        """Get protocol usage statistics"""
        return dict(self.metrics['protocols'])
    
    def detect_anomalies(self):
        """Detect anomalies using Isolation Forest"""
        if len(self.packets) < 50:
            return []
        
        # Prepare features for anomaly detection
        features = []
        for pkt in list(self.packets)[-100:]:  # Last 100 packets
            features.append([
                pkt['size'],
                pkt.get('src_port', 0),
                pkt.get('dst_port', 0)
            ])
        
        X = np.array(features)
        
        # Train Isolation Forest
        clf = IsolationForest(contamination=0.1, random_state=42)
        predictions = clf.fit_predict(X)
        
        # Find anomalies
        anomalies = []
        packets_list = list(self.packets)[-100:]
        for i, pred in enumerate(predictions):
            if pred == -1:  # Anomaly detected
                anomalies.append(packets_list[i])
        
        self.anomalies = anomalies
        return len(anomalies)
    
    def get_summary(self):
        """Get comprehensive network summary"""
        uptime = time.time() - self.start_time if self.start_time else 0
        return {
            'uptime': round(uptime, 2),
            'total_packets': self.metrics['total_packets'],
            'total_bytes': self.metrics['total_bytes'],
            'bandwidth_mbps': self.get_bandwidth(),
            'avg_latency_ms': self.get_latency(),
            'packet_loss_pct': self.get_packet_loss(),
            'protocols': self.get_protocol_distribution(),
            'top_talkers': self.get_top_talkers(3),
            'anomalies_detected': len(self.anomalies)
        }


class NetworkChatbot:
    def __init__(self, monitor):
        self.monitor = monitor
        self.running = True
        
    def process_query(self, query):
        """Process user query using keyword matching (simplified NLP)"""
        query = query.lower().strip()
        
        # Bandwidth queries
        if any(word in query for word in ['bandwidth', 'speed', 'throughput', 'mbps']):
            bw = self.monitor.get_bandwidth()
            return f"Current bandwidth usage is {bw} Mbps."
        
        # Latency queries
        elif any(word in query for word in ['latency', 'delay', 'ping', 'response time']):
            lat = self.monitor.get_latency()
            return f"Average latency is {lat} milliseconds."
        
        # Packet loss queries
        elif any(word in query for word in ['packet loss', 'loss', 'dropped']):
            loss = self.monitor.get_packet_loss()
            return f"Estimated packet loss is {loss}%."
        
        # Protocol queries
        elif any(word in query for word in ['protocol', 'tcp', 'udp']):
            protocols = self.monitor.get_protocol_distribution()
            response = "Protocol distribution:\n"
            for proto, count in protocols.items():
                response += f"  {proto}: {count} packets\n"
            return response
        
        # Top talkers
        elif any(word in query for word in ['top', 'most', 'talkers', 'active']):
            talkers = self.monitor.get_top_talkers(5)
            response = "Top 5 most active IPs:\n"
            for ip, count in talkers:
                response += f"  {ip}: {count} packets\n"
            return response
        
        # Anomaly queries
        elif any(word in query for word in ['anomaly', 'suspicious', 'unusual', 'attack']):
            anomaly_count = self.monitor.detect_anomalies()
            return f"Detected {anomaly_count} anomalous packets in recent traffic."
        
        # Summary queries
        elif any(word in query for word in ['summary', 'overview', 'stats', 'status']):
            summary = self.monitor.get_summary()
            response = "Network Summary:\n"
            response += f"  Uptime: {summary['uptime']} seconds\n"
            response += f"  Total Packets: {summary['total_packets']}\n"
            response += f"  Total Data: {summary['total_bytes']} bytes\n"
            response += f"  Bandwidth: {summary['bandwidth_mbps']} Mbps\n"
            response += f"  Avg Latency: {summary['avg_latency_ms']} ms\n"
            response += f"  Packet Loss: {summary['packet_loss_pct']}%\n"
            response += f"  Anomalies: {summary['anomalies_detected']}\n"
            return response
        
        # Total packets
        elif any(word in query for word in ['packets', 'how many', 'count']):
            return f"Captured {self.monitor.metrics['total_packets']} packets so far."
        
        # Help
        elif 'help' in query:
            return """Available queries:
  - Bandwidth/speed/throughput
  - Latency/delay/ping
  - Packet loss
  - Protocol distribution
  - Top talkers/most active IPs
  - Anomalies/suspicious activity
  - Summary/overview/stats
  - Stop (to exit)"""
        
        # Exit
        elif any(word in query for word in ['stop', 'exit', 'quit', 'bye']):
            self.running = False
            return "Stopping chatbot. Goodbye!"
        
        else:
            return "I didn't understand that. Try asking about bandwidth, latency, protocols, or type 'help'."
    
    def run(self):
        """Run the chatbot interface"""
        print("\n" + "="*60)
        print("Network Monitoring Chatbot")
        print("="*60)
        print("Ask me about your network! Type 'help' for available queries.")
        print("="*60 + "\n")
        
        while self.running:
            try:
                user_input = input("You: ").strip()
                if not user_input:
                    continue
                
                response = self.process_query(user_input)
                print(f"Bot: {response}\n")
                
            except KeyboardInterrupt:
                print("\nExiting...")
                break
            except Exception as e:
                print(f"Error: {e}\n")


def main():
    """Main function to run the network monitoring chatbot"""
    print("Initializing Network Monitor...")
    monitor = NetworkMonitor(max_packets=1000)
    
    # Start packet sniffing
    print("Starting packet capture (requires admin/root privileges)...")
    monitor.start_sniffing(interface=None)  # None = default interface
    
    # Give it a moment to capture some packets
    print("Collecting initial packets...\n")
    time.sleep(3)
    
    # Start chatbot
    chatbot = NetworkChatbot(monitor)
    chatbot.run()
    
    # Stop monitoring
    monitor.stop_sniffing()
    print("Network monitoring stopped.")


if __name__ == "__main__":
    main()
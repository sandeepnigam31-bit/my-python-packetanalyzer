"""
PCAP Parser - Core packet parsing engine
Extracts and structures packet data from PCAP files
"""

from scapy.all import rdpcap, IP, TCP, UDP, DNS, ICMP
from scapy.layers.inet import IP
from scapy.layers.l2 import Ether
from typing import List, Dict, Any, Tuple
from datetime import datetime
import struct


class PacketData:
    """Structured representation of a single packet"""
    
    def __init__(self, packet_num: int, timestamp: float, packet):
        self.packet_num = packet_num
        self.timestamp = timestamp
        self.raw_packet = packet
        self.layers = {}
        self.src_ip = None
        self.dst_ip = None
        self.src_port = None
        self.dst_port = None
        self.protocol = None
        self.payload_size = 0
        self.flags = {}
        
        self._parse_layers()
    
    def _parse_layers(self):
        """Extract all layers from packet"""
        packet = self.raw_packet
        
        # Ethernet layer
        if packet.haslayer(Ether):
            eth = packet[Ether]
            self.layers['ethernet'] = {
                'src_mac': eth.src,
                'dst_mac': eth.dst,
                'type': eth.type
            }
        
        # IP layer
        if packet.haslayer(IP):
            ip = packet[IP]
            self.src_ip = ip.src
            self.dst_ip = ip.dst
            self.protocol = ip.proto
            self.layers['ip'] = {
                'src': ip.src,
                'dst': ip.dst,
                'ttl': ip.ttl,
                'length': ip.len,
                'id': ip.id,
                'flags': ip.flags,
                'frag_offset': ip.frag
            }
        
        # TCP layer
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            self.src_port = tcp.sport
            self.dst_port = tcp.dport
            self.protocol = 'TCP'
            self.flags = {
                'SYN': tcp.flags.S,
                'ACK': tcp.flags.A,
                'FIN': tcp.flags.F,
                'RST': tcp.flags.R,
                'PSH': tcp.flags.P,
                'URG': tcp.flags.U
            }
            self.layers['tcp'] = {
                'src_port': tcp.sport,
                'dst_port': tcp.dport,
                'seq': tcp.seq,
                'ack': tcp.ack,
                'flags': str(tcp.flags),
                'window': tcp.window,
                'payload_size': len(tcp.payload)
            }
            self.payload_size = len(tcp.payload)
        
        # UDP layer
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            self.src_port = udp.sport
            self.dst_port = udp.dport
            self.protocol = 'UDP'
            self.layers['udp'] = {
                'src_port': udp.sport,
                'dst_port': udp.dport,
                'length': udp.len,
                'payload_size': len(udp.payload)
            }
            self.payload_size = len(udp.payload)
        
        # DNS layer
        if packet.haslayer(DNS):
            dns = packet[DNS]
            self.layers['dns'] = {
                'is_response': dns.qr,
                'opcode': dns.opcode,
                'response_code': dns.rcode,
                'questions': dns.qdcount,
                'answers': dns.ancount
            }
        
        # ICMP layer
        if packet.haslayer(ICMP):
            icmp = packet[ICMP]
            self.protocol = 'ICMP'
            self.layers['icmp'] = {
                'type': icmp.type,
                'code': icmp.code
            }
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert packet to dictionary"""
        return {
            'packet_num': self.packet_num,
            'timestamp': self.timestamp,
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'src_port': self.src_port,
            'dst_port': self.dst_port,
            'protocol': self.protocol,
            'payload_size': self.payload_size,
            'flags': self.flags,
            'layers': self.layers
        }


class PCAPParser:
    """Main PCAP file parser"""
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.packets: List[PacketData] = []
        self.start_time = None
        self.end_time = None
        self.total_bytes = 0
        self.protocol_stats = {}
        self.conversations = {}  # (src_ip, dst_ip) -> packet_count
    
    def parse(self) -> bool:
        """Parse PCAP file and extract packets"""
        try:
            raw_packets = rdpcap(self.file_path)
            
            for idx, packet in enumerate(raw_packets):
                packet_data = PacketData(idx, packet.time, packet)
                self.packets.append(packet_data)
                
                # Track timing
                if self.start_time is None:
                    self.start_time = packet.time
                self.end_time = packet.time
                
                # Track bytes
                self.total_bytes += len(packet)
                
                # Track protocols
                protocol = packet_data.protocol or 'Unknown'
                self.protocol_stats[protocol] = self.protocol_stats.get(protocol, 0) + 1
                
                # Track conversations
                if packet_data.src_ip and packet_data.dst_ip:
                    conv_key = (packet_data.src_ip, packet_data.dst_ip)
                    self.conversations[conv_key] = self.conversations.get(conv_key, 0) + 1
            
            return True
        
        except Exception as e:
            print(f"Error parsing PCAP: {str(e)}")
            return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get overall PCAP statistics"""
        duration = (self.end_time - self.start_time) if self.start_time and self.end_time else 0
        
        # Convert EDecimal timestamps to float
        start_time_float = float(self.start_time) if self.start_time else None
        end_time_float = float(self.end_time) if self.end_time else None
        
        return {
            'total_packets': len(self.packets),
            'total_bytes': self.total_bytes,
            'duration_seconds': float(duration),
            'packets_per_second': len(self.packets) / float(duration) if duration > 0 else 0,
            'average_packet_size': self.total_bytes / len(self.packets) if self.packets else 0,
            'protocol_distribution': self.protocol_stats,
            'unique_conversations': len(self.conversations),
            'start_time': datetime.fromtimestamp(start_time_float).isoformat() if start_time_float else None,
            'end_time': datetime.fromtimestamp(end_time_float).isoformat() if end_time_float else None
        }
    
    def get_packets(self) -> List[Dict[str, Any]]:
        """Get all parsed packets as dictionaries"""
        return [p.to_dict() for p in self.packets]
    
    def get_packet_flow(self) -> List[Dict[str, Any]]:
        """Get conversation flow (simplified view)"""
        conversations_list = []
        
        for (src, dst), count in sorted(self.conversations.items(), key=lambda x: x[1], reverse=True):
            conversations_list.append({
                'source': src,
                'destination': dst,
                'packet_count': count
            })
        
        return conversations_list

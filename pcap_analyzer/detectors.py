"""
Issue Detector - Identifies network problems in packet captures
"""

from typing import List, Dict, Any
from dataclasses import dataclass
from enum import Enum


class SeverityLevel(Enum):
    """Issue severity classification"""
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


@dataclass
class Issue:
    """Represents a detected issue"""
    category: str
    severity: SeverityLevel
    title: str
    description: str
    affected_packets: List[int]
    suggested_fix: str
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'category': self.category,
            'severity': self.severity.value,
            'title': self.title,
            'description': self.description,
            'affected_packets': self.affected_packets,
            'suggested_fix': self.suggested_fix
        }


class IssueDetector:
    """Detects network issues in PCAP data"""
    
    def __init__(self, packets: List[Dict[str, Any]]):
        self.packets = packets
        self.issues: List[Issue] = []
        self.tcp_flows = {}  # Track TCP connections
        self.dns_queries = {}  # Track DNS queries
    
    def detect_all(self) -> List[Issue]:
        """Run all detection engines"""
        self.issues = []
        
        if not self.packets:
            return self.issues
        
        self._detect_tcp_issues()
        self._detect_dns_issues()
        self._detect_ssl_issues()
        self._detect_latency_issues()
        self._detect_packet_loss()
        
        return self.issues
    
    def _detect_tcp_issues(self):
        """Detect TCP retransmissions, resets, timeouts"""
        tcp_packets = {}  # (src, dst, sport, dport) -> packets
        
        # Group TCP packets by flow
        for packet in self.packets:
            if packet.get('protocol') != 'TCP':
                continue
            
            src = packet.get('src_ip')
            dst = packet.get('dst_ip')
            sport = packet.get('src_port')
            dport = packet.get('dst_port')
            
            if not all([src, dst, sport, dport]):
                continue
            
            flow_key = (src, dst, sport, dport)
            if flow_key not in tcp_packets:
                tcp_packets[flow_key] = []
            tcp_packets[flow_key].append(packet)
        
        # Analyze each flow
        for flow_key, flow_packets in tcp_packets.items():
            src, dst, sport, dport = flow_key
            
            # Check for retransmissions (same seq number twice)
            seq_numbers = {}
            retransmit_packets = []
            
            for packet in flow_packets:
                tcp_layer = packet.get('layers', {}).get('tcp', {})
                seq = tcp_layer.get('seq')
                
                if seq is not None:
                    if seq in seq_numbers:
                        retransmit_packets.append(packet['packet_num'])
                    else:
                        seq_numbers[seq] = packet['packet_num']
            
            if retransmit_packets:
                self.issues.append(Issue(
                    category='TCP',
                    severity=SeverityLevel.WARNING,
                    title=f'TCP Retransmissions detected: {src}:{sport} → {dst}:{dport}',
                    description=f'Detected {len(retransmit_packets)} retransmitted packets. This indicates network congestion or packet loss.',
                    affected_packets=retransmit_packets[:5],  # Show first 5
                    suggested_fix='Check network congestion, increase TCP timeout, or verify link quality.'
                ))
            
            # Check for RST flags
            rst_packets = []
            for packet in flow_packets:
                flags = packet.get('flags', {})
                if flags.get('RST'):
                    rst_packets.append(packet['packet_num'])
            
            if rst_packets:
                self.issues.append(Issue(
                    category='TCP',
                    severity=SeverityLevel.CRITICAL,
                    title=f'TCP Reset detected: {src}:{sport} → {dst}:{dport}',
                    description='Connection was forcefully closed. This usually means unexpected disconnection or firewall rule violation.',
                    affected_packets=rst_packets,
                    suggested_fix='Verify server is running, check firewall rules, and ensure client is allowed to connect.'
                ))
            
            # Check for lack of FIN (connection not properly closed)
            has_fin = any(p.get('flags', {}).get('FIN') for p in flow_packets)
            if len(flow_packets) > 10 and not has_fin:
                self.issues.append(Issue(
                    category='TCP',
                    severity=SeverityLevel.WARNING,
                    title=f'TCP connection not properly closed: {src}:{sport} → {dst}:{dport}',
                    description='Connection appears to hang without proper FIN handshake.',
                    affected_packets=[flow_packets[-1]['packet_num']],
                    suggested_fix='Check for application timeouts or socket hang issues.'
                ))
    
    def _detect_dns_issues(self):
        """Detect DNS failures and timeouts"""
        dns_queries = {}  # transaction_id -> (query_packet, response_packet)
        
        for packet in self.packets:
            dns_layer = packet.get('layers', {}).get('dns', {})
            if not dns_layer:
                continue
            
            # This is a simplified DNS detection
            src = packet.get('src_ip')
            dst = packet.get('dst_ip')
            dport = packet.get('dst_port')
            
            if dport == 53 or dport == 5353:  # DNS ports
                response_code = dns_layer.get('response_code', 0)
                
                if response_code != 0 and response_code is not None:
                    # Non-zero response code indicates error
                    error_names = {
                        1: 'Format Error',
                        2: 'Server Failure',
                        3: 'Name Error (NXDOMAIN)',
                        4: 'Not Implemented',
                        5: 'Query Refused'
                    }
                    
                    error_name = error_names.get(response_code, f'Error Code {response_code}')
                    
                    self.issues.append(Issue(
                        category='DNS',
                        severity=SeverityLevel.WARNING,
                        title=f'DNS {error_name}',
                        description=f'DNS query to {dst} failed with {error_name}. Domain may not exist or DNS server rejected the query.',
                        affected_packets=[packet['packet_num']],
                        suggested_fix='Verify domain name is correct, check DNS server configuration, or try a different DNS server.'
                    ))
    
    def _detect_ssl_issues(self):
        """Detect SSL/TLS handshake failures"""
        # Check for port 443 with unusual patterns
        https_packets = {}  # (src, dst) -> packets
        
        for packet in self.packets:
            dport = packet.get('dst_port')
            if dport != 443:
                continue
            
            src = packet.get('src_ip')
            dst = packet.get('dst_ip')
            sport = packet.get('src_port')
            
            if not all([src, dst, sport]):
                continue
            
            flow_key = (src, dst, sport, dport)
            if flow_key not in https_packets:
                https_packets[flow_key] = []
            https_packets[flow_key].append(packet)
        
        # Look for RSTs on HTTPS (failed handshake)
        for flow_key, packets in https_packets.items():
            rst_count = sum(1 for p in packets if p.get('flags', {}).get('RST'))
            
            if rst_count > 0 and len(packets) < 10:  # Few packets + RST = handshake failure
                src, dst, sport, dport = flow_key
                self.issues.append(Issue(
                    category='SSL/TLS',
                    severity=SeverityLevel.CRITICAL,
                    title=f'SSL/TLS Handshake Failure: {src}:{sport} → {dst}',
                    description='HTTPS connection failed during handshake. Certificate may be invalid, expired, or untrusted.',
                    affected_packets=[p['packet_num'] for p in packets if p.get('flags', {}).get('RST')],
                    suggested_fix='Verify SSL certificate validity, check certificate chain, or update root certificates.'
                ))
    
    def _detect_latency_issues(self):
        """Detect unusual inter-packet gaps indicating latency"""
        if len(self.packets) < 2:
            return
        
        large_gaps = []
        
        for i in range(1, len(self.packets)):
            prev_time = self.packets[i-1].get('timestamp', 0)
            curr_time = self.packets[i].get('timestamp', 0)
            
            gap = curr_time - prev_time
            
            # Flag gaps > 1 second
            if gap > 1.0:
                large_gaps.append({
                    'packet_num': self.packets[i]['packet_num'],
                    'gap': gap,
                    'between': f"{self.packets[i-1].get('src_ip')} and {self.packets[i].get('dst_ip')}"
                })
        
        if large_gaps:
            worst_gap = max(large_gaps, key=lambda x: x['gap'])
            
            self.issues.append(Issue(
                category='Latency',
                severity=SeverityLevel.WARNING,
                title=f'High Latency Detected: {worst_gap["gap"]:.2f}s gap',
                description=f'Large time gap ({worst_gap["gap"]:.2f} seconds) between packets. Indicates network congestion or slow server response.',
                affected_packets=[worst_gap['packet_num']],
                suggested_fix='Check server performance, network congestion, and verify physical link quality.'
            ))
    
    def _detect_packet_loss(self):
        """Detect missing ACKs and out-of-order packets"""
        tcp_packets = {}  # (src, dst) -> [(seq, ack, packet_num), ...]
        
        for packet in self.packets:
            if packet.get('protocol') != 'TCP':
                continue
            
            tcp_layer = packet.get('layers', {}).get('tcp', {})
            seq = tcp_layer.get('seq')
            ack = tcp_layer.get('ack')
            
            if seq is None or ack is None:
                continue
            
            src = packet.get('src_ip')
            dst = packet.get('dst_ip')
            flow_key = (src, dst)
            
            if flow_key not in tcp_packets:
                tcp_packets[flow_key] = []
            
            tcp_packets[flow_key].append({
                'seq': seq,
                'ack': ack,
                'packet_num': packet['packet_num'],
                'timestamp': packet.get('timestamp')
            })
        
        # Check for out-of-order packets
        for flow_key, packets in tcp_packets.items():
            src, dst = flow_key
            out_of_order = []
            
            for i in range(1, len(packets)):
                if packets[i]['seq'] < packets[i-1]['seq']:
                    out_of_order.append(packets[i]['packet_num'])
            
            if out_of_order:
                self.issues.append(Issue(
                    category='Packet Loss',
                    severity=SeverityLevel.WARNING,
                    title=f'Out-of-order packets: {src} → {dst}',
                    description='Packets received out of order. This can cause performance issues and retransmissions.',
                    affected_packets=out_of_order[:5],
                    suggested_fix='Check for network equipment reordering packets or switch to more stable network path.'
                ))

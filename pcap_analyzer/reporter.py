"""
Report Generator - Formats analysis results into various outputs
"""

import json
import csv
from io import StringIO
from typing import List, Dict, Any
from datetime import datetime


class ReportGenerator:
    """Generates reports in multiple formats"""
    
    def __init__(self, stats: Dict[str, Any], packets: List[Dict[str, Any]], 
                 issues: List[Dict[str, Any]], conversations: List[Dict[str, Any]]):
        self.stats = stats
        self.packets = packets
        self.issues = issues
        self.conversations = conversations
        self.report_time = datetime.now().isoformat()
    
    def generate_json_report(self) -> str:
        """Generate complete JSON report"""
        report = {
            'metadata': {
                'generated_at': self.report_time,
                'pcap_analyzer_version': '1.0.0'
            },
            'summary': {
                'total_packets': self.stats.get('total_packets', 0),
                'total_bytes': self.stats.get('total_bytes', 0),
                'duration_seconds': self.stats.get('duration_seconds', 0),
                'packets_per_second': round(self.stats.get('packets_per_second', 0), 2),
                'average_packet_size': round(self.stats.get('average_packet_size', 0), 2),
                'unique_conversations': self.stats.get('unique_conversations', 0),
                'start_time': self.stats.get('start_time'),
                'end_time': self.stats.get('end_time')
            },
            'protocol_distribution': self.stats.get('protocol_distribution', {}),
            'issues': {
                'critical': len([i for i in self.issues if i['severity'] == 'critical']),
                'warnings': len([i for i in self.issues if i['severity'] == 'warning']),
                'info': len([i for i in self.issues if i['severity'] == 'info']),
                'details': self.issues
            },
            'traffic_flow': self.conversations,
            'top_protocols': self._get_top_protocols(5),
            'top_conversations': self._get_top_conversations(10)
        }
        
        return json.dumps(report, indent=2)
    
    def generate_csv_statistics(self) -> str:
        """Generate CSV with packet statistics"""
        output = StringIO()
        
        if not self.packets:
            return "No packets to export"
        
        # Write summary
        writer = csv.writer(output)
        writer.writerow(['PCAP Analysis Summary'])
        writer.writerow(['Generated', self.report_time])
        writer.writerow(['Total Packets', self.stats.get('total_packets', 0)])
        writer.writerow(['Total Bytes', self.stats.get('total_bytes', 0)])
        writer.writerow(['Duration (seconds)', round(self.stats.get('duration_seconds', 0), 2)])
        writer.writerow(['Average Packet Size', round(self.stats.get('average_packet_size', 0), 2)])
        writer.writerow([])
        
        # Write protocol stats
        writer.writerow(['Protocol Distribution'])
        writer.writerow(['Protocol', 'Count', 'Percentage'])
        
        total = sum(self.stats.get('protocol_distribution', {}).values())
        for protocol, count in sorted(self.stats.get('protocol_distribution', {}).items(), 
                                     key=lambda x: x[1], reverse=True):
            percentage = (count / total * 100) if total > 0 else 0
            writer.writerow([protocol, count, f'{percentage:.1f}%'])
        
        writer.writerow([])
        
        # Write issues summary
        writer.writerow(['Detected Issues'])
        writer.writerow(['Severity', 'Category', 'Title', 'Description', 'Affected Packets'])
        
        for issue in self.issues:
            writer.writerow([
                issue['severity'].upper(),
                issue['category'],
                issue['title'],
                issue['description'],
                ', '.join(map(str, issue['affected_packets'][:3]))
            ])
        
        return output.getvalue()
    
    def generate_csv_packets(self) -> str:
        """Generate CSV with detailed packet information"""
        output = StringIO()
        
        if not self.packets:
            return "No packets to export"
        
        writer = csv.writer(output)
        
        # Write header
        writer.writerow([
            'Packet#', 'Timestamp', 'Src IP', 'Dst IP', 'Src Port', 'Dst Port',
            'Protocol', 'Payload Size', 'TCP Flags', 'Details'
        ])
        
        # Write packets
        for packet in self.packets[:1000]:  # Limit to first 1000 for performance
            flags_str = ', '.join([k for k, v in packet.get('flags', {}).items() if v])
            
            writer.writerow([
                packet.get('packet_num', ''),
                packet.get('timestamp', ''),
                packet.get('src_ip', ''),
                packet.get('dst_ip', ''),
                packet.get('src_port', ''),
                packet.get('dst_port', ''),
                packet.get('protocol', ''),
                packet.get('payload_size', 0),
                flags_str,
                self._get_packet_description(packet)
            ])
        
        return output.getvalue()
    
    def generate_html_summary(self) -> str:
        """Generate HTML summary (for beginner mode)"""
        critical_count = len([i for i in self.issues if i['severity'] == 'critical'])
        warning_count = len([i for i in self.issues if i['severity'] == 'warning'])
        
        severity_color = 'green' if critical_count == 0 else 'red'
        
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .summary {{ background: #f5f5f5; padding: 15px; border-radius: 5px; margin-bottom: 20px; }}
        .stat {{ display: inline-block; margin-right: 30px; }}
        .stat-value {{ font-size: 24px; font-weight: bold; color: #333; }}
        .stat-label {{ color: #666; font-size: 12px; }}
        .issues {{ margin-top: 20px; }}
        .issue {{ background: #fff; border-left: 4px solid #ddd; padding: 15px; margin-bottom: 10px; }}
        .issue.critical {{ border-left-color: #d32f2f; }}
        .issue.warning {{ border-left-color: #f57c00; }}
        .issue.info {{ border-left-color: #1976d2; }}
        .issue-title {{ font-weight: bold; margin-bottom: 5px; }}
        .traffic-flow {{ margin-top: 20px; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: #f5f5f5; font-weight: bold; }}
    </style>
</head>
<body>
    <h1>PCAP Analysis Report</h1>
    <p>Generated: {self.report_time}</p>
    
    <div class="summary">
        <div class="stat">
            <div class="stat-value">{self.stats.get('total_packets', 0)}</div>
            <div class="stat-label">Total Packets</div>
        </div>
        <div class="stat">
            <div class="stat-value">{round(self.stats.get('total_bytes', 0) / 1024 / 1024, 2)} MB</div>
            <div class="stat-label">Data Volume</div>
        </div>
        <div class="stat">
            <div class="stat-value">{round(self.stats.get('duration_seconds', 0), 2)}s</div>
            <div class="stat-label">Duration</div>
        </div>
        <div class="stat">
            <div class="stat-value">{self.stats.get('unique_conversations', 0)}</div>
            <div class="stat-label">Conversations</div>
        </div>
    </div>
    
    <h2>Protocol Distribution</h2>
    <table>
        <tr><th>Protocol</th><th>Packets</th><th>Percentage</th></tr>
"""
        
        total = sum(self.stats.get('protocol_distribution', {}).values())
        for protocol, count in sorted(self.stats.get('protocol_distribution', {}).items(), 
                                     key=lambda x: x[1], reverse=True):
            percentage = (count / total * 100) if total > 0 else 0
            html += f"<tr><td>{protocol}</td><td>{count}</td><td>{percentage:.1f}%</td></tr>"
        
        html += """
    </table>
    
    <div class="issues">
        <h2>Issues Detected</h2>
"""
        
        if critical_count == 0 and warning_count == 0:
            html += '<p style="color: green; font-weight: bold;">✓ No issues detected!</p>'
        else:
            html += f'<p><strong>Critical:</strong> {critical_count} | <strong>Warnings:</strong> {warning_count}</p>'
            
            for issue in self.issues:
                severity = issue['severity'].lower()
                html += f"""
        <div class="issue {severity}">
            <div class="issue-title">{issue['title']}</div>
            <p>{issue['description']}</p>
            <p><strong>Fix:</strong> {issue['suggested_fix']}</p>
        </div>
"""
        
        html += """
    </div>
    
    <h2>Top Conversations</h2>
    <table>
        <tr><th>Source</th><th>Destination</th><th>Packets</th></tr>
"""
        
        for conv in self.conversations[:10]:
            html += f"<tr><td>{conv['source']}</td><td>{conv['destination']}</td><td>{conv['packet_count']}</td></tr>"
        
        html += """
    </table>
</body>
</html>
"""
        
        return html
    
    def _get_top_protocols(self, limit: int) -> List[Dict[str, Any]]:
        """Get top protocols by packet count"""
        protocols = self.stats.get('protocol_distribution', {})
        sorted_protocols = sorted(protocols.items(), key=lambda x: x[1], reverse=True)
        
        return [
            {'protocol': proto, 'packets': count}
            for proto, count in sorted_protocols[:limit]
        ]
    
    def _get_top_conversations(self, limit: int) -> List[Dict[str, Any]]:
        """Get top conversations by packet count"""
        return self.conversations[:limit]
    
    def _get_packet_description(self, packet: Dict[str, Any]) -> str:
        """Get human-readable packet description"""
        protocol = packet.get('protocol', 'Unknown')
        
        if protocol == 'TCP':
            flags = packet.get('flags', {})
            flags_str = ', '.join([k for k, v in flags.items() if v])
            return f"TCP {flags_str}"
        
        elif protocol == 'DNS':
            dns = packet.get('layers', {}).get('dns', {})
            if dns.get('is_response'):
                return f"DNS Response (code: {dns.get('response_code')})"
            else:
                return "DNS Query"
        
        elif protocol == 'ICMP':
            icmp = packet.get('layers', {}).get('icmp', {})
            return f"ICMP Type {icmp.get('type')}"
        
        else:
            return protocol

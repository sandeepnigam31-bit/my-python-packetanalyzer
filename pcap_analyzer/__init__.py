"""
PCAP Analyzer - A comprehensive packet capture analysis library
Parses PCAP files, detects network issues, and generates reports
"""

from .parser import PCAPParser, PacketData
from .detectors import IssueDetector, Issue, SeverityLevel
from .reporter import ReportGenerator

__version__ = '1.0.0'
__author__ = 'Network Analysis Team'

__all__ = [
    'PCAPParser',
    'PacketData',
    'IssueDetector',
    'Issue',
    'SeverityLevel',
    'ReportGenerator'
]


def analyze_pcap(file_path: str) -> dict:
    """
    Quick-start function to analyze a PCAP file
    
    Args:
        file_path: Path to PCAP file
    
    Returns:
        Dictionary with analysis results
    """
    parser = PCAPParser(file_path)
    if not parser.parse():
        return {'error': 'Failed to parse PCAP file'}
    
    detector = IssueDetector(parser.get_packets())
    issues = detector.detect_all()
    
    return {
        'success': True,
        'statistics': parser.get_statistics(),
        'packets': parser.get_packets(),
        'issues': [issue.to_dict() for issue in issues],
        'traffic_flow': parser.get_packet_flow()
    }

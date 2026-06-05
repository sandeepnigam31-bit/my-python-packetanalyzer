#!/usr/bin/env python3
"""
Standalone PCAP Analyzer Test Script
Tests the library directly without needing the web server
"""

import sys
import json
import argparse
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent))

from pcap_analyzer import PCAPParser, IssueDetector, ReportGenerator


def print_banner():
    """Print welcome banner"""
    print("\n" + "="*70)
    print("  📊 PCAP ANALYZER - Standalone Library Test")
    print("="*70 + "\n")


def analyze_pcap_file(file_path: str, output_format: str = 'summary'):
    """
    Analyze a PCAP file and display results
    
    Args:
        file_path: Path to PCAP file
        output_format: 'summary', 'detailed', 'json', 'csv'
    """
    
    file_path = Path(file_path)
    
    if not file_path.exists():
        print(f"❌ Error: File not found: {file_path}")
        return False
    
    if not file_path.suffix.lower() in ['.pcap', '.pcapng']:
        print(f"❌ Error: Not a PCAP file: {file_path}")
        return False
    
    print(f"📁 Loading: {file_path.name}")
    print(f"📏 Size: {file_path.stat().st_size / 1024 / 1024:.2f} MB\n")
    
    # Parse PCAP
    print("⏳ Parsing PCAP file...")
    parser = PCAPParser(str(file_path))
    
    if not parser.parse():
        print("❌ Failed to parse PCAP file")
        return False
    
    print(f"✅ Parsed {len(parser.packets)} packets\n")
    
    # Get results
    stats = parser.get_statistics()
    packets = parser.get_packets()
    conversations = parser.get_packet_flow()
    
    # Detect issues
    print("🔍 Detecting issues...")
    detector = IssueDetector(packets)
    issues = detector.detect_all()
    issues_dicts = [issue.to_dict() for issue in issues]
    print(f"✅ Found {len(issues)} issue(s)\n")
    
    # Display results based on format
    if output_format == 'summary':
        display_summary(stats, issues_dicts, conversations)
    
    elif output_format == 'detailed':
        display_detailed(stats, packets, issues_dicts, conversations)
    
    elif output_format == 'json':
        display_json(stats, packets, issues_dicts, conversations)
    
    elif output_format == 'csv':
        display_csv(stats, issues_dicts)
    
    # Generate full reports
    print("\n" + "="*70)
    print("  📊 GENERATING REPORTS")
    print("="*70 + "\n")
    
    reporter = ReportGenerator(stats, packets, issues_dicts, conversations)
    
    # Save JSON report
    json_file = file_path.with_suffix('.analysis.json')
    with open(json_file, 'w', encoding='utf-8') as f:
        f.write(reporter.generate_json_report())
    print(f"✅ JSON report: {json_file}")
    
    # Save CSV stats
    csv_stats_file = file_path.with_suffix('.stats.csv')
    with open(csv_stats_file, 'w', encoding='utf-8') as f:
        f.write(reporter.generate_csv_statistics())
    print(f"✅ CSV statistics: {csv_stats_file}")
    
    # Save CSV packets
    csv_packets_file = file_path.with_suffix('.packets.csv')
    with open(csv_packets_file, 'w', encoding='utf-8') as f:
        f.write(reporter.generate_csv_packets())
    print(f"✅ CSV packets: {csv_packets_file}")
    
    # Save HTML report
    html_file = file_path.with_suffix('.report.html')
    with open(html_file, 'w', encoding='utf-8') as f:
        f.write(reporter.generate_html_summary())
    print(f"✅ HTML report: {html_file}")
    
    print("\n✨ Analysis complete!\n")
    return True


def display_summary(stats, issues, conversations):
    """Display summary view"""
    print("="*70)
    print("  📊 ANALYSIS SUMMARY")
    print("="*70 + "\n")
    
    # Statistics
    print("📈 STATISTICS")
    print("-" * 70)
    print(f"  Total Packets:         {stats['total_packets']}")
    print(f"  Total Bytes:           {stats['total_bytes']:,} ({stats['total_bytes']/1024/1024:.2f} MB)")
    print(f"  Duration:              {stats['duration_seconds']:.2f} seconds")
    print(f"  Packets/Second:        {stats['packets_per_second']:.2f}")
    print(f"  Average Packet Size:   {stats['average_packet_size']:.2f} bytes")
    print(f"  Unique Conversations:  {stats['unique_conversations']}")
    print(f"  Start Time:            {stats['start_time']}")
    print(f"  End Time:              {stats['end_time']}")
    
    # Protocols
    print("\n🔌 PROTOCOL DISTRIBUTION")
    print("-" * 70)
    total = sum(stats['protocol_distribution'].values())
    for protocol, count in sorted(stats['protocol_distribution'].items(), 
                                  key=lambda x: x[1], reverse=True):
        percentage = (count / total * 100) if total > 0 else 0
        bar = '█' * int(percentage / 5)
        print(f"  {protocol:12} {count:6}  ({percentage:5.1f}%) {bar}")
    
    # Issues
    print("\n⚠️  ISSUES DETECTED")
    print("-" * 70)
    
    if not issues:
        print("  ✓ No issues detected!")
    else:
        critical = [i for i in issues if i['severity'] == 'critical']
        warnings = [i for i in issues if i['severity'] == 'warning']
        
        if critical:
            print(f"\n  🔴 CRITICAL ({len(critical)}):")
            for issue in critical:
                print(f"    • {issue['title']}")
                print(f"      {issue['description']}")
        
        if warnings:
            print(f"\n  🟡 WARNINGS ({len(warnings)}):")
            for issue in warnings:
                print(f"    • {issue['title']}")
                print(f"      {issue['description']}")
    
    # Top conversations
    print("\n🔄 TOP CONVERSATIONS")
    print("-" * 70)
    for i, conv in enumerate(conversations[:5], 1):
        print(f"  {i}. {conv['source']:20} → {conv['destination']:20} ({conv['packet_count']} packets)")


def display_detailed(stats, packets, issues, conversations):
    """Display detailed packet-level view"""
    print("="*70)
    print("  🔬 DETAILED ANALYSIS")
    print("="*70 + "\n")
    
    # Sample packets
    print("📦 PACKET SAMPLES (First 20)")
    print("-" * 70)
    print(f"{'#':>4} {'Timestamp':>12} {'Src IP':>15} {'Dst IP':>15} {'Protocol':>8} {'Size':>6}")
    print("-" * 70)
    
    for packet in packets[:20]:
        print(f"{packet['packet_num']:4d} {packet['timestamp']:>12.4f} "
              f"{str(packet['src_ip'] or 'N/A'):>15} "
              f"{str(packet['dst_ip'] or 'N/A'):>15} "
              f"{str(packet['protocol'] or 'N/A'):>8} "
              f"{packet['payload_size']:>6d}")
    
    # Detailed issues
    print("\n\n⚠️  DETAILED ISSUE ANALYSIS")
    print("-" * 70)
    
    if issues:
        for issue in issues:
            print(f"\n{issue['severity'].upper()}: {issue['title']}")
            print(f"Category: {issue['category']}")
            print(f"Description: {issue['description']}")
            print(f"Affected Packets: {', '.join(map(str, issue['affected_packets'][:10]))}")
            print(f"Suggested Fix: {issue['suggested_fix']}")
    else:
        print("✓ No issues detected!")


def display_json(stats, packets, issues, conversations):
    """Display raw JSON output"""
    print("="*70)
    print("  📋 JSON OUTPUT")
    print("="*70 + "\n")
    
    output = {
        'statistics': stats,
        'issues_summary': {
            'total': len(issues),
            'critical': len([i for i in issues if i['severity'] == 'critical']),
            'warnings': len([i for i in issues if i['severity'] == 'warning'])
        },
        'issues_details': issues,
        'top_conversations': conversations[:10],
        'packet_samples': packets[:20]
    }
    
    print(json.dumps(output, indent=2))


def display_csv(stats, issues):
    """Display CSV format"""
    print("="*70)
    print("  📊 CSV STATISTICS")
    print("="*70 + "\n")
    
    print("SUMMARY")
    print("Metric,Value")
    print(f"Total Packets,{stats['total_packets']}")
    print(f"Total Bytes,{stats['total_bytes']}")
    print(f"Duration (seconds),{stats['duration_seconds']:.2f}")
    print(f"Average Packet Size,{stats['average_packet_size']:.2f}")
    
    print("\nPROTOCOL DISTRIBUTION")
    print("Protocol,Count")
    for protocol, count in sorted(stats['protocol_distribution'].items(),
                                  key=lambda x: x[1], reverse=True):
        print(f"{protocol},{count}")
    
    print("\nISSUES")
    print("Severity,Category,Title,Description")
    for issue in issues:
        print(f'{issue["severity"]},{issue["category"]},"{issue["title"]}","{issue["description"]}"')


def main():
    """Main entry point"""
    print_banner()
    
    parser = argparse.ArgumentParser(
        description='PCAP Analyzer - Analyze packet capture files',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python analyze.py capture.pcap                    # Summary view
  python analyze.py capture.pcap -f detailed        # Detailed view
  python analyze.py capture.pcap -f json            # JSON output
  python analyze.py capture.pcap -f csv             # CSV statistics
        """
    )
    
    parser.add_argument('pcap_file', help='Path to PCAP file')
    parser.add_argument('-f', '--format', 
                       choices=['summary', 'detailed', 'json', 'csv'],
                       default='summary',
                       help='Output format (default: summary)')
    
    args = parser.parse_args()
    
    success = analyze_pcap_file(args.pcap_file, args.format)
    
    sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()

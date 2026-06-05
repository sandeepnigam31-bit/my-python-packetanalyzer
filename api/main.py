"""
FastAPI Backend for PCAP Analyzer
Provides REST API for file upload and analysis
"""

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.responses import JSONResponse, FileResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from io import BytesIO
import tempfile
import os
import json
from typing import Optional
import sys

# Add parent directory to path to import pcap_analyzer
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pcap_analyzer import PCAPParser, IssueDetector, ReportGenerator

app = FastAPI(
    title="PCAP Analyzer API",
    description="Analyze packet captures and detect network issues",
    version="1.0.0"
)

# Enable CORS for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Store for temporary analysis results (in production, use database)
analysis_cache = {}


@app.get("/")
async def root():
    """Serve the frontend"""
    frontend_file = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 
        'frontend', 
        'index.html'
    )
    if os.path.exists(frontend_file):
        return FileResponse(frontend_file, media_type="text/html")
    return {
        "status": "running",
        "service": "PCAP Analyzer API",
        "version": "1.0.0"
    }


@app.post("/api/analyze")
async def analyze_pcap(file: UploadFile = File(...)):
    """
    Upload and analyze a PCAP file
    
    Args:
        file: PCAP file (max 50MB)
    
    Returns:
        Analysis results with statistics, issues, and traffic flow
    """
    
    # Validate file size (50MB limit)
    MAX_SIZE = 50 * 1024 * 1024
    contents = await file.read()
    
    if len(contents) > MAX_SIZE:
        raise HTTPException(
            status_code=413,
            detail=f"File too large. Maximum size is 50MB. Got {len(contents) / 1024 / 1024:.1f}MB"
        )
    
    # Validate file extension
    if not file.filename.endswith('.pcap') and not file.filename.endswith('.pcapng'):
        raise HTTPException(
            status_code=400,
            detail="Invalid file format. Please upload a .pcap or .pcapng file"
        )
    
    try:
        # Write to temporary file
        with tempfile.NamedTemporaryFile(delete=False, suffix='.pcap') as tmp:
            tmp.write(contents)
            tmp_path = tmp.name
        
        # Parse PCAP
        parser = PCAPParser(tmp_path)
        if not parser.parse():
            raise HTTPException(
                status_code=400,
                detail="Failed to parse PCAP file. File may be corrupted."
            )
        
        # Detect issues
        packets = parser.get_packets()
        detector = IssueDetector(packets)
        issues = detector.detect_all()
        
        # Generate reports
        issues_dicts = [issue.to_dict() for issue in issues]
        reporter = ReportGenerator(
            parser.get_statistics(),
            packets,
            issues_dicts,
            parser.get_packet_flow()
        )
        
        # Build response
        result = {
            'success': True,
            'statistics': parser.get_statistics(),
            'issues': {
                'total': len(issues_dicts),
                'critical': len([i for i in issues_dicts if i['severity'] == 'critical']),
                'warnings': len([i for i in issues_dicts if i['severity'] == 'warning']),
                'details': issues_dicts
            },
            'traffic_flow': parser.get_packet_flow(),
            'top_protocols': reporter._get_top_protocols(5),
            'packets_sample': packets[:100]  # First 100 packets for preview
        }
        
        # Store reports for export
        analysis_id = os.path.basename(tmp_path)
        analysis_cache[analysis_id] = {
            'json_report': reporter.generate_json_report(),
            'csv_stats': reporter.generate_csv_statistics(),
            'csv_packets': reporter.generate_csv_packets(),
            'html_summary': reporter.generate_html_summary()
        }
        
        result['analysis_id'] = analysis_id
        
        return result
    
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error analyzing PCAP: {str(e)}"
        )
    
    finally:
        # Clean up temporary file
        try:
            os.unlink(tmp_path)
        except:
            pass


@app.get("/api/export/{analysis_id}/{format}")
async def export_report(analysis_id: str, format: str):
    """
    Export analysis results in different formats
    
    Args:
        analysis_id: ID of the analysis
        format: Export format (json, csv-stats, csv-packets, html)
    
    Returns:
        File download
    """
    
    if analysis_id not in analysis_cache:
        raise HTTPException(
            status_code=404,
            detail="Analysis not found. Please upload and analyze a file first."
        )
    
    reports = analysis_cache[analysis_id]
    
    if format == 'json':
        return JSONResponse(
            content=json.loads(reports['json_report']),
            media_type="application/json"
        )
    
    elif format == 'csv-stats':
        return StreamingResponse(
            BytesIO(reports['csv_stats'].encode()),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=pcap_analysis_stats.csv"}
        )
    
    elif format == 'csv-packets':
        return StreamingResponse(
            BytesIO(reports['csv_packets'].encode()),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=pcap_analysis_packets.csv"}
        )
    
    elif format == 'html':
        return StreamingResponse(
            BytesIO(reports['html_summary'].encode()),
            media_type="text/html",
            headers={"Content-Disposition": "attachment; filename=pcap_analysis_report.html"}
        )
    
    else:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown format: {format}. Use: json, csv-stats, csv-packets, html"
        )


@app.get("/api/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "service": "PCAP Analyzer",
        "timestamp": __import__('datetime').datetime.now().isoformat()
    }


# Error handlers
@app.exception_handler(Exception)
async def general_exception_handler(request, exc):
    import traceback
    print(f"ERROR: {exc}")
    traceback.print_exc()
    return JSONResponse(
        status_code=500,
        content={"detail": f"Internal server error: {str(exc)}"}
    )


# Serve frontend static files (mount at end to not interfere with API routes)
frontend_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'frontend')
if os.path.exists(frontend_path):
    app.mount("/", StaticFiles(directory=frontend_path, html=True), name="frontend")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

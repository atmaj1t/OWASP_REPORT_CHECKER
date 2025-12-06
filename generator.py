"""
Report Generator for validated vulnerability findings.
"""
import json
import csv
from pathlib import Path
from typing import List, Dict, Any
from datetime import datetime
from jinja2 import Template
from models import ValidationReport, ValidatedFinding, FindingType


class ReportGenerator:
    """Generates reports in multiple formats."""
    
    def __init__(self, output_dir: str = "./output"):
        """Initialize report generator."""
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def generate_reports(self, report: ValidationReport, formats: List[str] = None):
        """Generate reports in specified formats."""
        if formats is None:
            formats = ['html', 'json', 'csv']
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        for fmt in formats:
            if fmt == 'html':
                self._generate_html(report, timestamp)
            elif fmt == 'json':
                self._generate_json(report, timestamp)
            elif fmt == 'csv':
                self._generate_csv(report, timestamp)
    
    def _generate_html(self, report: ValidationReport, timestamp: str):
        """Generate HTML report."""
        html_template = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OWASP Dependency-Check False Positive Detection Report</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            line-height: 1.6;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        h1 {
            color: #333;
            border-bottom: 3px solid #4CAF50;
            padding-bottom: 10px;
        }
        h2 {
            color: #555;
            margin-top: 30px;
        }
        .summary {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin: 30px 0;
        }
        .summary-card {
            padding: 20px;
            border-radius: 6px;
            text-align: center;
        }
        .summary-card.total { background-color: #e3f2fd; color: #1976d2; }
        .summary-card.false-positive { background-color: #fff3e0; color: #f57c00; }
        .summary-card.true-positive { background-color: #ffebee; color: #c62828; }
        .summary-card.uncertain { background-color: #f3e5f5; color: #7b1fa2; }
        .summary-card .number {
            font-size: 2.5em;
            font-weight: bold;
            display: block;
        }
        .summary-card .label {
            font-size: 0.9em;
            text-transform: uppercase;
            margin-top: 5px;
        }
        .section {
            margin: 30px 0;
        }
        .finding {
            border: 1px solid #ddd;
            border-radius: 6px;
            padding: 15px;
            margin: 15px 0;
            background-color: #fafafa;
        }
        .finding.true-positive {
            border-left: 4px solid #c62828;
        }
        .finding.false-positive {
            border-left: 4px solid #f57c00;
        }
        .finding.uncertain {
            border-left: 4px solid #7b1fa2;
        }
        .finding-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }
        .finding-title {
            font-weight: bold;
            font-size: 1.1em;
            color: #333;
        }
        .badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 12px;
            font-size: 0.85em;
            font-weight: bold;
        }
        .badge.true-positive { background-color: #c62828; color: white; }
        .badge.false-positive { background-color: #f57c00; color: white; }
        .badge.uncertain { background-color: #7b1fa2; color: white; }
        .badge.severity-critical { background-color: #c62828; color: white; }
        .badge.severity-high { background-color: #f57c00; color: white; }
        .badge.severity-medium { background-color: #ffc107; color: #333; }
        .badge.severity-low { background-color: #4CAF50; color: white; }
        .finding-details {
            margin-top: 10px;
            font-size: 0.9em;
        }
        .finding-details p {
            margin: 5px 0;
        }
        .cve-list {
            margin: 10px 0;
        }
        .cve-item {
            display: inline-block;
            margin: 5px 10px 5px 0;
            padding: 3px 8px;
            background-color: #e0e0e0;
            border-radius: 4px;
            font-family: monospace;
        }
        .suppression-snippet {
            background-color: #263238;
            color: #aed581;
            padding: 15px;
            border-radius: 4px;
            font-family: 'Courier New', monospace;
            font-size: 0.85em;
            overflow-x: auto;
            margin-top: 10px;
        }
        .confidence {
            font-size: 0.85em;
            color: #666;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }
        th {
            background-color: #4CAF50;
            color: white;
            font-weight: bold;
        }
        tr:hover {
            background-color: #f5f5f5;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>OWASP Dependency-Check False Positive Detection Report</h1>
        <p><strong>Generated:</strong> {{ timestamp }}</p>
        
        <div class="summary">
            <div class="summary-card total">
                <span class="number">{{ summary.total_findings }}</span>
                <span class="label">Total Findings</span>
            </div>
            <div class="summary-card true-positive">
                <span class="number">{{ summary.true_positives }}</span>
                <span class="label">True Positives</span>
            </div>
            <div class="summary-card false-positive">
                <span class="number">{{ summary.false_positives }}</span>
                <span class="label">False Positives</span>
            </div>
            <div class="summary-card uncertain">
                <span class="number">{{ summary.uncertain }}</span>
                <span class="label">Uncertain</span>
            </div>
        </div>
        
        {% if verified_vulnerabilities %}
        <div class="section">
            <h2>Verified Vulnerabilities (True Positives)</h2>
            {% for finding in verified_vulnerabilities %}
            <div class="finding true-positive">
                <div class="finding-header">
                    <span class="finding-title">{{ finding.finding.dependency_name }}:{{ finding.finding.dependency_version }}</span>
                    <span>
                        <span class="badge true-positive">True Positive</span>
                        {% for cve in finding.finding.cves %}
                        <span class="badge severity-{{ cve.severity.value.lower() }}">{{ cve.severity.value }}</span>
                        {% endfor %}
                    </span>
                </div>
                <div class="finding-details">
                    <p><strong>File Path:</strong> {{ finding.finding.file_path }}</p>
                    <p><strong>Ecosystem:</strong> {{ finding.finding.ecosystem.value }}</p>
                    <div class="cve-list">
                        <strong>CVEs:</strong>
                        {% for cve in finding.finding.cves %}
                        <span class="cve-item">{{ cve.id }}</span>
                        {% endfor %}
                    </div>
                    {% if finding.matched_dependency %}
                    <p><strong>Matched Dependency:</strong> {{ finding.matched_dependency.name }}:{{ finding.matched_dependency.version }}</p>
                    {% endif %}
                    <p class="confidence"><strong>Confidence:</strong> {{ "%.1f%%"|format(finding.confidence * 100) }}</p>
                </div>
            </div>
            {% endfor %}
        </div>
        {% endif %}
        
        {% if false_positives %}
        <div class="section">
            <h2>False Positives</h2>
            {% for finding in false_positives %}
            <div class="finding false-positive">
                <div class="finding-header">
                    <span class="finding-title">{{ finding.finding.dependency_name }}:{{ finding.finding.dependency_version }}</span>
                    <span>
                        <span class="badge false-positive">False Positive</span>
                        {% for cve in finding.finding.cves %}
                        <span class="badge severity-{{ cve.severity.value.lower() }}">{{ cve.severity.value }}</span>
                        {% endfor %}
                    </span>
                </div>
                <div class="finding-details">
                    <p><strong>File Path:</strong> {{ finding.finding.file_path }}</p>
                    <p><strong>Ecosystem:</strong> {{ finding.finding.ecosystem.value }}</p>
                    <div class="cve-list">
                        <strong>CVEs:</strong>
                        {% for cve in finding.finding.cves %}
                        <span class="cve-item">{{ cve.id }}</span>
                        {% endfor %}
                    </div>
                    {% if finding.false_positive_reason %}
                    <p><strong>Reason:</strong> {{ finding.false_positive_reason.reason_type }}</p>
                    <p><strong>Explanation:</strong> {{ finding.false_positive_reason.explanation }}</p>
                    {% endif %}
                    {% if finding.suppression_snippet %}
                    <div class="suppression-snippet">
                        <strong>Suggested Suppression:</strong><br>
                        <pre>{{ finding.suppression_snippet }}</pre>
                    </div>
                    {% endif %}
                    <p class="confidence"><strong>Confidence:</strong> {{ "%.1f%%"|format(finding.confidence * 100) }}</p>
                </div>
            </div>
            {% endfor %}
        </div>
        {% endif %}
        
        {% if uncertain_findings %}
        <div class="section">
            <h2>Uncertain Findings (Requires Manual Review)</h2>
            {% for finding in uncertain_findings %}
            <div class="finding uncertain">
                <div class="finding-header">
                    <span class="finding-title">{{ finding.finding.dependency_name }}:{{ finding.finding.dependency_version }}</span>
                    <span>
                        <span class="badge uncertain">Uncertain</span>
                        {% for cve in finding.finding.cves %}
                        <span class="badge severity-{{ cve.severity.value.lower() }}">{{ cve.severity.value }}</span>
                        {% endfor %}
                    </span>
                </div>
                <div class="finding-details">
                    <p><strong>File Path:</strong> {{ finding.finding.file_path }}</p>
                    <p><strong>Ecosystem:</strong> {{ finding.finding.ecosystem.value }}</p>
                    <div class="cve-list">
                        <strong>CVEs:</strong>
                        {% for cve in finding.finding.cves %}
                        <span class="cve-item">{{ cve.id }}</span>
                        {% endfor %}
                    </div>
                    <p class="confidence"><strong>Confidence:</strong> {{ "%.1f%%"|format(finding.confidence * 100) }}</p>
                </div>
            </div>
            {% endfor %}
        </div>
        {% endif %}
    </div>
</body>
</html>
"""
        
        template = Template(html_template)
        html_content = template.render(
            timestamp=timestamp,
            summary=report.summary,
            verified_vulnerabilities=report.verified_vulnerabilities,
            false_positives=report.false_positives,
            uncertain_findings=report.uncertain_findings
        )
        
        output_file = self.output_dir / f"validation_report_{timestamp}.html"
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f"HTML report generated: {output_file}")
    
    def _generate_json(self, report: ValidationReport, timestamp: str):
        """Generate JSON report."""
        report_data = {
            'timestamp': timestamp,
            'summary': report.summary,
            'verified_vulnerabilities': [
                self._finding_to_dict(f) for f in report.verified_vulnerabilities
            ],
            'false_positives': [
                self._finding_to_dict(f) for f in report.false_positives
            ],
            'uncertain_findings': [
                self._finding_to_dict(f) for f in report.uncertain_findings
            ]
        }
        
        output_file = self.output_dir / f"validation_report_{timestamp}.json"
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, default=str)
        
        print(f"JSON report generated: {output_file}")
    
    def _generate_csv(self, report: ValidationReport, timestamp: str):
        """Generate CSV report."""
        output_file = self.output_dir / f"validation_report_{timestamp}.csv"
        
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            
            # Write header
            writer.writerow([
                'Type', 'Dependency', 'Version', 'File Path', 'Ecosystem',
                'CVE IDs', 'Severity', 'Confidence', 'Reason', 'Explanation'
            ])
            
            # Write all findings
            for finding in report.verified_vulnerabilities + report.false_positives + report.uncertain_findings:
                cve_ids = ', '.join([cve.id for cve in finding.finding.cves])
                severities = ', '.join(set([cve.severity.value for cve in finding.finding.cves]))
                
                reason = ''
                explanation = ''
                if finding.false_positive_reason:
                    reason = finding.false_positive_reason.reason_type
                    explanation = finding.false_positive_reason.explanation
                
                writer.writerow([
                    finding.finding_type.value,
                    finding.finding.dependency_name,
                    finding.finding.dependency_version,
                    finding.finding.file_path,
                    finding.finding.ecosystem.value,
                    cve_ids,
                    severities,
                    f"{finding.confidence:.2%}",
                    reason,
                    explanation
                ])
        
        print(f"CSV report generated: {output_file}")
    
    def _finding_to_dict(self, finding: ValidatedFinding) -> Dict[str, Any]:
        """Convert finding to dictionary."""
        return {
            'finding_type': finding.finding_type.value,
            'dependency_name': finding.finding.dependency_name,
            'dependency_version': finding.finding.dependency_version,
            'file_path': finding.finding.file_path,
            'ecosystem': finding.finding.ecosystem.value,
            'cves': [
                {
                    'id': cve.id,
                    'severity': cve.severity.value,
                    'description': cve.description
                }
                for cve in finding.finding.cves
            ],
            'confidence': finding.confidence,
            'false_positive_reason': {
                'reason_type': finding.false_positive_reason.reason_type,
                'explanation': finding.false_positive_reason.explanation
            } if finding.false_positive_reason else None,
            'matched_dependency': {
                'name': finding.matched_dependency.name,
                'version': finding.matched_dependency.version
            } if finding.matched_dependency else None,
            'suppression_snippet': finding.suppression_snippet
        }
    
    def generate_suppression_file(self, report: ValidationReport, timestamp: str):
        """Generate OWASP Dependency-Check suppression XML file."""
        suppressions = []
        
        for finding in report.false_positives:
            if finding.suppression_snippet:
                suppressions.append(finding.suppression_snippet)
        
        if not suppressions:
            print("No suppressions to generate.")
            return
        
        xml_content = """<?xml version="1.0" encoding="UTF-8"?>
<suppressions xmlns="https://jeremylong.github.io/DependencyCheck/dependency-suppression.1.3.xsd">
""" + "\n".join(suppressions) + """
</suppressions>"""
        
        output_file = self.output_dir / f"suppressions_{timestamp}.xml"
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(xml_content)
        
        print(f"Suppression file generated: {output_file}")


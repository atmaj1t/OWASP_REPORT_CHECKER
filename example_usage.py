"""
Example usage of the OWASP Dependency-Check False Positive Detector.

This script demonstrates programmatic usage of the detector.
"""
from parser import OWASPReportParser
from resolver import DependencyResolver
from detector import FalsePositiveDetector
from generator import ReportGenerator
from models import ValidationReport, FindingType


def example_usage():
    """Example of using the detector programmatically."""
    
    # Example paths (replace with actual paths)
    report_path = "dependency-check-report.html"
    dependency_files = ["package.json", "package-lock.json"]
    
    # Step 1: Parse OWASP report
    print("Parsing OWASP Dependency-Check report...")
    parser = OWASPReportParser(report_path)
    findings = parser.parse()
    print(f"Found {len(findings)} vulnerability findings")
    
    # Step 2: Build dependency graph
    print("Building dependency graph...")
    resolver = DependencyResolver()
    dependency_graph = resolver.resolve_from_files(dependency_files)
    print(f"Found {len(dependency_graph.dependencies)} dependencies")
    
    # Step 3: Detect false positives
    print("Validating findings...")
    detector = FalsePositiveDetector(dependency_graph)
    validated_findings = detector.validate_findings(findings)
    
    # Organize findings
    verified_vulns = [f for f in validated_findings if f.finding_type == FindingType.TRUE_POSITIVE]
    false_positives = [f for f in validated_findings if f.finding_type == FindingType.FALSE_POSITIVE]
    uncertain = [f for f in validated_findings if f.finding_type == FindingType.UNCERTAIN]
    
    print(f"True positives: {len(verified_vulns)}")
    print(f"False positives: {len(false_positives)}")
    print(f"Uncertain: {len(uncertain)}")
    
    # Step 4: Generate reports
    print("Generating reports...")
    summary = {
        'total_findings': len(validated_findings),
        'true_positives': len(verified_vulns),
        'false_positives': len(false_positives),
        'uncertain': len(uncertain),
        'confidence_score': sum(f.confidence for f in validated_findings) / len(validated_findings) if validated_findings else 0.0
    }
    
    validation_report = ValidationReport(
        verified_vulnerabilities=verified_vulns,
        false_positives=false_positives,
        uncertain_findings=uncertain,
        summary=summary,
        dependency_graph=dependency_graph
    )
    
    generator = ReportGenerator("./output")
    generator.generate_reports(validation_report, ['html', 'json', 'csv'])
    
    print("Done!")


if __name__ == '__main__':
    example_usage()


"""
Main CLI interface for OWASP Dependency-Check False Positive Detector.
"""
import argparse
import sys
from pathlib import Path
from models import ValidationReport, ValidatedFinding, FindingType
from parser import OWASPReportParser
from resolver import DependencyResolver
from detector import FalsePositiveDetector
from generator import ReportGenerator


def calculate_summary(validated_findings: list) -> dict:
    """Calculate summary statistics."""
    summary = {
        'total_findings': len(validated_findings),
        'true_positives': sum(1 for f in validated_findings if f.finding_type == FindingType.TRUE_POSITIVE),
        'false_positives': sum(1 for f in validated_findings if f.finding_type == FindingType.FALSE_POSITIVE),
        'uncertain': sum(1 for f in validated_findings if f.finding_type == FindingType.UNCERTAIN),
        'confidence_score': 0.0
    }
    
    if validated_findings:
        avg_confidence = sum(f.confidence for f in validated_findings) / len(validated_findings)
        summary['confidence_score'] = avg_confidence
    
    return summary


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='Automated OWASP Dependency-Check False Positive Detector',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py -r dependency-check-report.html -d package.json package-lock.json
  python main.py -r report.html -d pom.xml -o results/ -f html json
  python main.py -r report.html -d requirements.txt -s
        """
    )
    
    parser.add_argument(
        '-r', '--report',
        required=True,
        help='Path to OWASP Dependency-Check HTML report'
    )
    
    parser.add_argument(
        '-d', '--dependencies',
        required=True,
        nargs='+',
        help='Paths to dependency files (can specify multiple)'
    )
    
    parser.add_argument(
        '-o', '--output',
        default='./output',
        help='Output directory for reports (default: ./output)'
    )
    
    parser.add_argument(
        '-f', '--format',
        nargs='+',
        choices=['html', 'json', 'csv'],
        default=['html', 'json', 'csv'],
        help='Output formats (default: all)'
    )
    
    parser.add_argument(
        '-s', '--generate-suppression',
        action='store_true',
        help='Generate OWASP Dependency-Check suppression XML file'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose logging'
    )
    
    args = parser.parse_args()
    
    # Validate inputs
    report_path = Path(args.report)
    if not report_path.exists():
        print(f"Error: Report file not found: {args.report}")
        sys.exit(1)
    
    dependency_files = []
    for dep_file in args.dependencies:
        dep_path = Path(dep_file)
        if not dep_path.exists():
            print(f"Warning: Dependency file not found: {dep_file}")
        else:
            dependency_files.append(dep_file)
    
    if not dependency_files:
        print("Error: No valid dependency files found.")
        sys.exit(1)
    
    print("=" * 70)
    print("OWASP Dependency-Check False Positive Detector")
    print("=" * 70)
    print(f"\nReport: {args.report}")
    print(f"Dependencies: {', '.join(dependency_files)}")
    print(f"Output: {args.output}")
    print(f"Formats: {', '.join(args.format)}")
    print()
    
    try:
        # Step 1: Parse OWASP report
        print("[1/4] Parsing OWASP Dependency-Check report...")
        report_parser = OWASPReportParser(str(report_path))
        findings = report_parser.parse()
        print(f"      Found {len(findings)} vulnerability findings")
        
        if not findings:
            print("Warning: No findings extracted from report. Please verify the report format.")
        
        # Step 2: Build dependency graph
        print("[2/4] Building dependency graph...")
        resolver = DependencyResolver()
        dependency_graph = resolver.resolve_from_files(dependency_files)
        print(f"      Found {len(dependency_graph.dependencies)} dependencies")
        print(f"      Ecosystem: {dependency_graph.ecosystem.value}")
        
        if not dependency_graph.dependencies:
            print("Warning: No dependencies found. Please verify dependency files.")
        
        # Step 3: Detect false positives
        print("[3/4] Validating findings and detecting false positives...")
        detector = FalsePositiveDetector(dependency_graph)
        validated_findings = detector.validate_findings(findings)
        
        # Organize findings
        verified_vulns = [f for f in validated_findings if f.finding_type == FindingType.TRUE_POSITIVE]
        false_positives = [f for f in validated_findings if f.finding_type == FindingType.FALSE_POSITIVE]
        uncertain = [f for f in validated_findings if f.finding_type == FindingType.UNCERTAIN]
        
        print(f"      True positives: {len(verified_vulns)}")
        print(f"      False positives: {len(false_positives)}")
        print(f"      Uncertain: {len(uncertain)}")
        
        # Step 4: Generate reports
        print("[4/4] Generating reports...")
        summary = calculate_summary(validated_findings)
        
        validation_report = ValidationReport(
            verified_vulnerabilities=verified_vulns,
            false_positives=false_positives,
            uncertain_findings=uncertain,
            summary=summary,
            dependency_graph=dependency_graph
        )
        
        generator = ReportGenerator(args.output)
        generator.generate_reports(validation_report, args.format)
        
        if args.generate_suppression:
            from datetime import datetime
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            generator.generate_suppression_file(validation_report, timestamp)
        
        # Print summary
        print("\n" + "=" * 70)
        print("SUMMARY")
        print("=" * 70)
        print(f"Total Findings:        {summary['total_findings']}")
        print(f"True Positives:        {summary['true_positives']}")
        print(f"False Positives:       {summary['false_positives']}")
        print(f"Uncertain:            {summary['uncertain']}")
        print(f"Average Confidence:    {summary['confidence_score']:.1%}")
        print(f"\nReports saved to: {args.output}")
        print("=" * 70)
        
        # Exit code based on findings
        if summary['true_positives'] > 0:
            sys.exit(1)  # Exit with error if true positives found
        else:
            sys.exit(0)
            
    except Exception as e:
        print(f"\nError: {e}", file=sys.stderr)
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()


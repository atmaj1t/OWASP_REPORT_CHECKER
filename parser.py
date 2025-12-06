"""
OWASP Dependency-Check HTML Report Parser.
"""
import re
from typing import List, Optional
from bs4 import BeautifulSoup
from models import (
    VulnerabilityFinding, CVE, Evidence, Severity, Ecosystem, Dependency
)


class OWASPReportParser:
    """Parser for OWASP Dependency-Check HTML reports."""
    
    def __init__(self, report_path: str):
        """Initialize parser with report file path."""
        self.report_path = report_path
        self.soup = None
        
    def parse(self) -> List[VulnerabilityFinding]:
        """Parse the HTML report and extract vulnerability findings."""
        with open(self.report_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        self.soup = BeautifulSoup(content, 'lxml')
        
        findings = []
        
        # Find all dependency sections in the report
        # OWASP reports typically have dependency cards or sections
        dependency_sections = self._find_dependency_sections()
        
        for section in dependency_sections:
            finding = self._parse_dependency_section(section)
            if finding:
                findings.append(finding)
        
        return findings
    
    def _find_dependency_sections(self) -> List:
        """Find all dependency sections in the HTML report."""
        sections = []
        
        # Common patterns in OWASP Dependency-Check HTML reports:
        # 1. Table rows with class "dependencies" or similar
        # 2. Divs with class "panel" or "card"
        # 3. Sections with vulnerability data
        
        # Try multiple selectors
        selectors = [
            'table#dependencies tbody tr',
            'div.dependency',
            'div.panel',
            'div.card',
            'section.dependency',
        ]
        
        for selector in selectors:
            elements = self.soup.select(selector)
            if elements:
                sections.extend(elements)
        
        # Also check for nested structures
        if not sections:
            # Fallback: look for tables with vulnerability data
            tables = self.soup.find_all('table')
            for table in tables:
                rows = table.find_all('tr')
                if rows and len(rows) > 1:  # Has header and data rows
                    sections.extend(rows[1:])  # Skip header
        
        return sections
    
    def _parse_dependency_section(self, section) -> Optional[VulnerabilityFinding]:
        """Parse a single dependency section."""
        try:
            # Extract dependency information
            dep_name, dep_version, file_path = self._extract_dependency_info(section)
            
            if not dep_name:
                return None
            
            # Extract CVEs
            cves = self._extract_cves(section)
            
            if not cves:
                return None
            
            # Extract evidence
            evidence = self._extract_evidence(section)
            
            # Determine ecosystem
            ecosystem = self._detect_ecosystem(dep_name, file_path, evidence)
            
            finding = VulnerabilityFinding(
                dependency_name=dep_name,
                dependency_version=dep_version or "unknown",
                file_path=file_path or "",
                cves=cves,
                evidence=evidence,
                ecosystem=ecosystem
            )
            
            return finding
            
        except Exception as e:
            print(f"Error parsing dependency section: {e}")
            return None
    
    def _extract_dependency_info(self, section) -> tuple:
        """Extract dependency name, version, and file path."""
        dep_name = None
        dep_version = None
        file_path = None
        
        # Try to find dependency name in various ways
        name_selectors = [
            'td:nth-of-type(1)',
            '.dependency-name',
            'h3', 'h4',
            'strong',
            '[data-name]'
        ]
        
        for selector in name_selectors:
            elem = section.select_one(selector)
            if elem:
                text = elem.get_text(strip=True)
                if text and len(text) > 0:
                    # Try to parse "name:version" format
                    if ':' in text:
                        parts = text.split(':', 1)
                        dep_name = parts[0].strip()
                        if len(parts) > 1:
                            dep_version = parts[1].strip()
                    else:
                        dep_name = text
                    break
        
        # Extract version
        if not dep_version:
            version_patterns = [
                r'\b(\d+\.\d+\.\d+[\w\-\.]*)\b',  # Semantic version
                r'v?(\d+\.\d+)',  # Major.minor
            ]
            
            version_elem = section.select_one('.version, [data-version], td:nth-of-type(2)')
            if version_elem:
                version_text = version_elem.get_text(strip=True)
                for pattern in version_patterns:
                    match = re.search(pattern, version_text)
                    if match:
                        dep_version = match.group(1)
                        break
        
        # Extract file path
        path_elem = section.select_one('.file-path, [data-path], td:nth-of-type(3), a[href*="file://"]')
        if path_elem:
            file_path = path_elem.get_text(strip=True) or path_elem.get('href', '')
            if file_path.startswith('file://'):
                file_path = file_path[7:]
        
        return dep_name, dep_version, file_path
    
    def _extract_cves(self, section) -> List[CVE]:
        """Extract CVE information from dependency section."""
        cves = []
        
        # Find CVE links or text
        cve_pattern = r'CVE-\d{4}-\d{4,}'
        
        # Look in various places
        cve_links = section.find_all('a', href=re.compile(cve_pattern, re.I))
        cve_texts = section.find_all(string=re.compile(cve_pattern, re.I))
        
        cve_ids = set()
        for link in cve_links:
            href = link.get('href', '')
            match = re.search(cve_pattern, href, re.I)
            if match:
                cve_ids.add(match.group().upper())
        
        for text in cve_texts:
            match = re.search(cve_pattern, text, re.I)
            if match:
                cve_ids.add(match.group().upper())
        
        # Also check in tables or structured data
        cve_cells = section.select('td, .cve')
        for cell in cve_cells:
            text = cell.get_text()
            matches = re.findall(cve_pattern, text, re.I)
            cve_ids.update([m.upper() for m in matches])
        
        # Extract severity for each CVE
        for cve_id in cve_ids:
            severity = self._extract_cve_severity(section, cve_id)
            cve = CVE(
                id=cve_id,
                severity=severity,
                description=self._extract_cve_description(section, cve_id)
            )
            cves.append(cve)
        
        return cves
    
    def _extract_cve_severity(self, section, cve_id: str) -> Severity:
        """Extract severity for a specific CVE."""
        # Look for severity indicators near the CVE
        severity_patterns = {
            'critical': Severity.CRITICAL,
            'high': Severity.HIGH,
            'medium': Severity.MEDIUM,
            'low': Severity.LOW,
        }
        
        text = section.get_text().lower()
        cve_index = text.find(cve_id.lower())
        if cve_index >= 0:
            # Look in surrounding text
            context = text[max(0, cve_index-200):cve_index+200]
            for keyword, severity in severity_patterns.items():
                if keyword in context:
                    return severity
        
        # Check for CVSS scores
        cvss_pattern = r'CVSS:\s*(\d+\.\d+)'
        cvss_match = re.search(cvss_pattern, section.get_text(), re.I)
        if cvss_match:
            score = float(cvss_match.group(1))
            if score >= 9.0:
                return Severity.CRITICAL
            elif score >= 7.0:
                return Severity.HIGH
            elif score >= 4.0:
                return Severity.MEDIUM
            else:
                return Severity.LOW
        
        return Severity.MEDIUM  # Default
    
    def _extract_cve_description(self, section, cve_id: str) -> str:
        """Extract description for a specific CVE."""
        # Look for description text near the CVE
        cve_elem = section.find(string=re.compile(cve_id, re.I))
        if cve_elem:
            parent = cve_elem.parent
            # Try to find description in nearby elements
            desc_elem = parent.find_next(['p', 'div', 'span'], class_=re.compile('desc', re.I))
            if desc_elem:
                return desc_elem.get_text(strip=True)
        
        return f"Vulnerability in {cve_id}"
    
    def _extract_evidence(self, section) -> Evidence:
        """Extract evidence from dependency section."""
        evidence = Evidence()
        
        text = section.get_text()
        
        # Extract CPE
        cpe_pattern = r'cpe:/[a-z]:[^:\s]+'
        cpe_match = re.search(cpe_pattern, text, re.I)
        if cpe_match:
            evidence.cpe = cpe_match.group()
        
        # Extract PURL (Package URL)
        purl_pattern = r'pkg:[a-z]+/[^@\s]+@?[^\s]*'
        purl_match = re.search(purl_pattern, text, re.I)
        if purl_match:
            evidence.purl = purl_match.group()
        
        # Extract vendor/product from CPE or text
        if evidence.cpe:
            parts = evidence.cpe.split(':')
            if len(parts) >= 4:
                evidence.vendor = parts[3]
            if len(parts) >= 5:
                evidence.product = parts[4]
            if len(parts) >= 6:
                evidence.version = parts[5]
        
        # Extract filename
        filename_elem = section.select_one('.filename, [data-filename]')
        if filename_elem:
            evidence.filename = filename_elem.get_text(strip=True)
        
        return evidence
    
    def _detect_ecosystem(self, dep_name: str, file_path: str, evidence: Evidence) -> Ecosystem:
        """Detect the package ecosystem from dependency information."""
        # Check file path
        if file_path:
            if 'node_modules' in file_path or 'package.json' in file_path or '.npm' in file_path:
                return Ecosystem.NPM
            if 'yarn.lock' in file_path or '.yarn' in file_path:
                return Ecosystem.YARN
            if '.jar' in file_path or 'maven' in file_path.lower() or 'pom.xml' in file_path:
                return Ecosystem.MAVEN
            if 'gradle' in file_path.lower() or 'build.gradle' in file_path:
                return Ecosystem.GRADLE
            if '.whl' in file_path or 'site-packages' in file_path or 'requirements.txt' in file_path:
                return Ecosystem.PIP
            if 'poetry.lock' in file_path or 'Pipfile' in file_path:
                return Ecosystem.POETRY
            if '.dll' in file_path or '.csproj' in file_path or 'packages.config' in file_path:
                return Ecosystem.NUGET
        
        # Check PURL
        if evidence.purl:
            if evidence.purl.startswith('pkg:maven/'):
                return Ecosystem.MAVEN
            if evidence.purl.startswith('pkg:npm/'):
                return Ecosystem.NPM
            if evidence.purl.startswith('pkg:pypi/'):
                return Ecosystem.PIP
            if evidence.purl.startswith('pkg:nuget/'):
                return Ecosystem.NUGET
        
        # Check CPE
        if evidence.cpe:
            if ':java:' in evidence.cpe.lower() or ':maven:' in evidence.cpe.lower():
                return Ecosystem.MAVEN
            if ':npm:' in evidence.cpe.lower() or ':node:' in evidence.cpe.lower():
                return Ecosystem.NPM
            if ':python:' in evidence.cpe.lower() or ':pip:' in evidence.cpe.lower():
                return Ecosystem.PIP
        
        return Ecosystem.UNKNOWN


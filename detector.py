"""
False Positive Detection Engine.
"""
from typing import List, Optional, Dict, Tuple
from models import (
    VulnerabilityFinding, Dependency, DependencyGraph, ValidatedFinding,
    FindingType, FalsePositiveReason, Ecosystem
)
from utils import (
    normalize_version, compare_versions, matches_package_name,
    normalize_package_name, extract_version_from_cpe, is_test_dependency
)


class FalsePositiveDetector:
    """Detects false positives in OWASP Dependency-Check reports."""
    
    def __init__(self, dependency_graph: DependencyGraph):
        """Initialize detector with dependency graph."""
        self.graph = dependency_graph
    
    def validate_findings(self, findings: List[VulnerabilityFinding]) -> List[ValidatedFinding]:
        """Validate all findings and classify them."""
        validated = []
        
        for finding in findings:
            validated_finding = self._validate_finding(finding)
            validated.append(validated_finding)
        
        return validated
    
    def _validate_finding(self, finding: VulnerabilityFinding) -> ValidatedFinding:
        """Validate a single finding."""
        # Try to find matching dependency in graph
        matched_deps = self._find_matching_dependencies(finding)
        
        if not matched_deps:
            # No matching dependency found - likely false positive
            return ValidatedFinding(
                finding=finding,
                finding_type=FindingType.FALSE_POSITIVE,
                false_positive_reason=FalsePositiveReason(
                    reason_type="wrong_component",
                    explanation=f"Dependency '{finding.dependency_name}' not found in project dependency tree",
                    evidence={'reported_name': finding.dependency_name, 'ecosystem': finding.ecosystem.value}
                ),
                confidence=0.9
            )
        
        # Check each matched dependency
        best_match = None
        best_confidence = 0.0
        false_positive_reason = None
        
        for dep in matched_deps:
            # Check version mismatch
            version_match_result = self._check_version_match(finding, dep)
            if version_match_result[0]:
                # Version matches - this is a true positive
                best_match = dep
                best_confidence = version_match_result[1]
                break
            else:
                # Version doesn't match - potential false positive
                if version_match_result[1] > best_confidence:
                    best_match = dep
                    best_confidence = version_match_result[1]
                    false_positive_reason = FalsePositiveReason(
                        reason_type="version_mismatch",
                        explanation=f"Reported version '{finding.dependency_version}' does not match actual version '{dep.version}'",
                        evidence={
                            'reported_version': finding.dependency_version,
                            'actual_version': dep.version,
                            'dependency_name': dep.name
                        }
                    )
        
        # Check for other false positive indicators
        if best_match:
            # Check if it's a test dependency
            if is_test_dependency(best_match.path or '', best_match.scope):
                if not false_positive_reason:
                    false_positive_reason = FalsePositiveReason(
                        reason_type="non_executable",
                        explanation=f"Dependency '{best_match.name}' is test-only and not included in production build",
                        evidence={'scope': best_match.scope, 'path': best_match.path}
                    )
                    best_confidence = 0.85
            
            # Check for shadowed/overridden dependencies
            if best_match.parent and not best_match.direct:
                # Check if there's a direct dependency that overrides this
                direct_override = self._check_for_direct_override(best_match)
                if direct_override:
                    if not false_positive_reason:
                        false_positive_reason = FalsePositiveReason(
                            reason_type="shadowed",
                            explanation=f"Transitive dependency '{best_match.name}' is shadowed by direct dependency '{direct_override.name}'",
                            evidence={
                                'transitive_dep': best_match.name,
                                'direct_dep': direct_override.name
                            }
                        )
                        best_confidence = 0.8
        
        # Determine finding type
        if false_positive_reason:
            finding_type = FindingType.FALSE_POSITIVE
        elif best_match and best_confidence > 0.8:
            finding_type = FindingType.TRUE_POSITIVE
        else:
            finding_type = FindingType.UNCERTAIN
        
        # Generate suppression snippet if false positive
        suppression_snippet = None
        if finding_type == FindingType.FALSE_POSITIVE and false_positive_reason:
            suppression_snippet = self._generate_suppression_snippet(finding, false_positive_reason)
        
        return ValidatedFinding(
            finding=finding,
            finding_type=finding_type,
            false_positive_reason=false_positive_reason,
            matched_dependency=best_match,
            confidence=best_confidence if best_match else 0.0,
            suppression_snippet=suppression_snippet
        )
    
    def _find_matching_dependencies(self, finding: VulnerabilityFinding) -> List[Dependency]:
        """Find dependencies in graph that match the finding."""
        matches = []
        
        # Try exact match first
        for dep_id, dep in self.graph.dependencies.items():
            if matches_package_name(finding.dependency_name, dep.name, finding.ecosystem):
                matches.append(dep)
        
        # If no matches found, try fuzzy matching
        if not matches:
            finding_name_norm = normalize_package_name(finding.dependency_name, finding.ecosystem)
            
            for dep_id, dep in self.graph.dependencies.items():
                dep_name_norm = normalize_package_name(dep.name, finding.ecosystem)
                
                # Check if names are similar
                if finding_name_norm in dep_name_norm or dep_name_norm in finding_name_norm:
                    matches.append(dep)
                
                # For Maven, check artifactId only
                if finding.ecosystem in [Ecosystem.MAVEN, Ecosystem.GRADLE]:
                    if ':' in finding_name_norm and ':' in dep_name_norm:
                        finding_artifact = finding_name_norm.split(':')[-1]
                        dep_artifact = dep_name_norm.split(':')[-1]
                        if finding_artifact == dep_artifact:
                            matches.append(dep)
        
        return matches
    
    def _check_version_match(self, finding: VulnerabilityFinding, dep: Dependency) -> Tuple[bool, float]:
        """
        Check if finding version matches dependency version.
        Returns: (matches, confidence)
        """
        reported_version = normalize_version(finding.dependency_version)
        actual_version = normalize_version(dep.version)
        
        if not reported_version or not actual_version:
            # Cannot determine, return low confidence
            return (False, 0.3)
        
        # Exact match
        if reported_version == actual_version:
            return (True, 1.0)
        
        # Check if versions are similar (e.g., 1.2.3 vs 1.2.3.0)
        if reported_version.startswith(actual_version) or actual_version.startswith(reported_version):
            return (True, 0.95)
        
        # Check version comparison
        comparison = compare_versions(reported_version, actual_version)
        if comparison == 0:
            return (True, 0.9)
        
        # Extract version from CPE if available
        if finding.evidence.cpe:
            cpe_version = extract_version_from_cpe(finding.evidence.cpe)
            if cpe_version:
                cpe_version_norm = normalize_version(cpe_version)
                if cpe_version_norm == actual_version:
                    return (True, 0.85)
                comparison_cpe = compare_versions(cpe_version_norm, actual_version)
                if comparison_cpe == 0:
                    return (True, 0.8)
        
        # Versions don't match
        return (False, 0.5)
    
    def _check_for_direct_override(self, transitive_dep: Dependency) -> Optional[Dependency]:
        """Check if a transitive dependency is overridden by a direct dependency."""
        if not transitive_dep.parent:
            return None
        
        # Find parent dependency
        parent_dep = None
        for dep_id, dep in self.graph.dependencies.items():
            if dep.name == transitive_dep.parent or dep_id == transitive_dep.parent:
                parent_dep = dep
                break
        
        # Check if there's a direct dependency with the same name
        dep_name = normalize_package_name(transitive_dep.name, transitive_dep.ecosystem)
        for dep_id, dep in self.graph.dependencies.items():
            if dep.direct and normalize_package_name(dep.name, dep.ecosystem) == dep_name:
                return dep
        
        return None
    
    def _generate_suppression_snippet(self, finding: VulnerabilityFinding, reason: FalsePositiveReason) -> str:
        """Generate OWASP Dependency-Check suppression XML snippet."""
        cve_ids = [cve.id for cve in finding.cves]
        cve_list = ', '.join(cve_ids)
        
        snippet = f"""<suppress>
    <notes><![CDATA[
    False positive identified by FPOS detector.
    Reason: {reason.reason_type}
    Explanation: {reason.explanation}
    ]]></notes>
    <gav>{finding.dependency_name}:{finding.dependency_version}</gav>
    <cve>{cve_list}</cve>
</suppress>"""
        
        return snippet


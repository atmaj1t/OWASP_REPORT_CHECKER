"""
Utility functions for dependency parsing and version comparison.
"""
import re
from typing import Optional, Tuple
from packaging import version as pkg_version
from packaging.specifiers import SpecifierSet
from models import Ecosystem


def normalize_version(version_str: str) -> Optional[str]:
    """Normalize version string to a comparable format."""
    if not version_str or version_str.lower() in ['unknown', 'none', '']:
        return None
    
    # Remove leading 'v' prefix
    version_str = re.sub(r'^v', '', version_str, flags=re.I)
    
    # Remove extra whitespace
    version_str = version_str.strip()
    
    # Try to extract semantic version
    # Match patterns like "1.2.3", "1.2.3-SNAPSHOT", "1.2.3.4"
    version_pattern = r'^(\d+(?:\.\d+){0,3})(?:[-_\.]?([a-zA-Z0-9\-_\.]+))?$'
    match = re.match(version_pattern, version_str)
    if match:
        base_version = match.group(1)
        # Pad version to at least 3 parts
        parts = base_version.split('.')
        while len(parts) < 3:
            parts.append('0')
        return '.'.join(parts[:3])
    
    return version_str


def compare_versions(version1: str, version2: str) -> int:
    """
    Compare two version strings.
    Returns: -1 if version1 < version2, 0 if equal, 1 if version1 > version2
    """
    try:
        v1 = normalize_version(version1)
        v2 = normalize_version(version2)
        
        if not v1 or not v2:
            return 0  # Cannot compare
        
        try:
            parsed_v1 = pkg_version.parse(v1)
            parsed_v2 = pkg_version.parse(v2)
            if parsed_v1 < parsed_v2:
                return -1
            elif parsed_v1 > parsed_v2:
                return 1
            return 0
        except:
            # Fallback to string comparison
            if v1 < v2:
                return -1
            elif v1 > v2:
                return 1
            return 0
    except:
        return 0


def version_in_range(version: str, version_range: str) -> bool:
    """Check if a version falls within a version range (e.g., ">=1.0.0,<2.0.0")."""
    try:
        normalized = normalize_version(version)
        if not normalized:
            return False
        
        spec = SpecifierSet(version_range)
        parsed_version = pkg_version.parse(normalized)
        return parsed_version in spec
    except:
        return False


def normalize_package_name(name: str, ecosystem: Ecosystem) -> str:
    """Normalize package name based on ecosystem conventions."""
    if not name:
        return ""
    
    name = name.strip().lower()
    
    if ecosystem == Ecosystem.MAVEN or ecosystem == Ecosystem.GRADLE:
        # Maven uses groupId:artifactId format
        if ':' in name:
            parts = name.split(':')
            if len(parts) >= 2:
                return f"{parts[0]}:{parts[1]}"
        return name
    
    elif ecosystem == Ecosystem.NPM or ecosystem == Ecosystem.YARN:
        # npm uses scoped packages like @scope/package
        # Remove any version suffixes
        name = re.sub(r'@[\d\.]+$', '', name)
        return name
    
    elif ecosystem == Ecosystem.PIP or ecosystem == Ecosystem.POETRY:
        # Python uses underscores, but package names often use hyphens
        # Normalize to lowercase, keep hyphens
        name = name.replace('_', '-')
        return name
    
    elif ecosystem == Ecosystem.NUGET:
        # NuGet is case-insensitive but preserves case
        return name.lower()
    
    return name.lower()


def parse_maven_coordinates(coords: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Parse Maven coordinates (groupId:artifactId:version)."""
    parts = coords.split(':')
    group_id = parts[0] if len(parts) > 0 else None
    artifact_id = parts[1] if len(parts) > 1 else None
    version = parts[2] if len(parts) > 2 else None
    return group_id, artifact_id, version


def matches_package_name(reported_name: str, actual_name: str, ecosystem: Ecosystem) -> bool:
    """Check if reported package name matches actual package name."""
    normalized_reported = normalize_package_name(reported_name, ecosystem)
    normalized_actual = normalize_package_name(actual_name, ecosystem)
    
    # Exact match
    if normalized_reported == normalized_actual:
        return True
    
    # For Maven, check groupId:artifactId format
    if ecosystem == Ecosystem.MAVEN or ecosystem == Ecosystem.GRADLE:
        # Try both directions
        if ':' in normalized_reported:
            reported_parts = normalized_reported.split(':')
            if ':' in normalized_actual:
                actual_parts = normalized_actual.split(':')
                # Match if artifactId matches (more flexible)
                if len(reported_parts) >= 2 and len(actual_parts) >= 2:
                    if reported_parts[1] == actual_parts[1]:
                        return True
            else:
                # Compare artifactId only
                if len(reported_parts) >= 2:
                    if reported_parts[1] == normalized_actual:
                        return True
        elif ':' in normalized_actual:
            actual_parts = normalized_actual.split(':')
            if len(actual_parts) >= 2:
                if normalized_reported == actual_parts[1]:
                    return True
    
    # Fuzzy matching: check if one contains the other
    if normalized_actual in normalized_reported or normalized_reported in normalized_actual:
        # But avoid false positives from common words
        if len(normalized_actual) > 3 and len(normalized_reported) > 3:
            return True
    
    return False


def extract_version_from_cpe(cpe: str) -> Optional[str]:
    """Extract version from CPE string."""
    if not cpe:
        return None
    
    # CPE format: cpe:/a:vendor:product:version:update:...
    parts = cpe.split(':')
    if len(parts) >= 6:
        version_part = parts[5]
        if version_part and version_part != '*':
            return version_part
    
    return None


def is_test_dependency(dependency_path: str, scope: Optional[str] = None) -> bool:
    """Check if dependency is test-only."""
    if scope and scope.lower() in ['test', 'testonly', 'testcompile']:
        return True
    
    test_indicators = ['test', 'tests', 'testing', 'spec']
    path_lower = dependency_path.lower()
    for indicator in test_indicators:
        if indicator in path_lower:
            return True
    
    return False


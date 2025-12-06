"""
Dependency Graph Builder for multiple ecosystems.
"""
import json
import re
import xml.etree.ElementTree as ET
from typing import List, Dict, Optional, Set
from pathlib import Path
from models import Dependency, DependencyGraph, Ecosystem
from utils import normalize_version, normalize_package_name, parse_maven_coordinates


class DependencyResolver:
    """Resolves dependencies from various ecosystem files."""
    
    def __init__(self):
        """Initialize the dependency resolver."""
        self.graph = DependencyGraph()
        self.processed_files: Set[str] = set()
    
    def resolve_from_files(self, file_paths: List[str]) -> DependencyGraph:
        """Resolve dependencies from a list of dependency files."""
        self.graph = DependencyGraph()
        self.processed_files.clear()
        
        for file_path in file_paths:
            if file_path in self.processed_files:
                continue
            
            path = Path(file_path)
            if not path.exists():
                print(f"Warning: File not found: {file_path}")
                continue
            
            self.processed_files.add(file_path)
            
            # Detect file type and parse accordingly
            if self._is_maven_pom(path):
                self._parse_maven_pom(path)
            elif self._is_gradle_file(path):
                self._parse_gradle_file(path)
            elif self._is_npm_package_json(path):
                self._parse_npm_package_json(path)
            elif self._is_npm_lockfile(path):
                self._parse_npm_lockfile(path)
            elif self._is_yarn_lockfile(path):
                self._parse_yarn_lockfile(path)
            elif self._is_python_requirements(path):
                self._parse_python_requirements(path)
            elif self._is_poetry_lock(path):
                self._parse_poetry_lock(path)
            elif self._is_pipfile_lock(path):
                self._parse_pipfile_lock(path)
            elif self._is_dotnet_csproj(path):
                self._parse_dotnet_csproj(path)
            elif self._is_dotnet_packages_config(path):
                self._parse_dotnet_packages_config(path)
        
        return self.graph
    
    def _is_maven_pom(self, path: Path) -> bool:
        """Check if file is a Maven pom.xml."""
        return path.name == 'pom.xml' or path.name.endswith('.pom')
    
    def _is_gradle_file(self, path: Path) -> bool:
        """Check if file is a Gradle build file."""
        return path.name in ['build.gradle', 'build.gradle.kts', 'settings.gradle']
    
    def _is_npm_package_json(self, path: Path) -> bool:
        """Check if file is package.json."""
        return path.name == 'package.json'
    
    def _is_npm_lockfile(self, path: Path) -> bool:
        """Check if file is package-lock.json."""
        return path.name == 'package-lock.json'
    
    def _is_yarn_lockfile(self, path: Path) -> bool:
        """Check if file is yarn.lock."""
        return path.name == 'yarn.lock'
    
    def _is_python_requirements(self, path: Path) -> bool:
        """Check if file is requirements.txt."""
        return path.name == 'requirements.txt'
    
    def _is_poetry_lock(self, path: Path) -> bool:
        """Check if file is poetry.lock."""
        return path.name == 'poetry.lock'
    
    def _is_pipfile_lock(self, path: Path) -> bool:
        """Check if file is Pipfile.lock."""
        return path.name == 'Pipfile.lock'
    
    def _is_dotnet_csproj(self, path: Path) -> bool:
        """Check if file is a .NET .csproj file."""
        return path.suffix == '.csproj'
    
    def _is_dotnet_packages_config(self, path: Path) -> bool:
        """Check if file is packages.config."""
        return path.name == 'packages.config'
    
    def _parse_maven_pom(self, path: Path):
        """Parse Maven pom.xml file."""
        try:
            tree = ET.parse(path)
            root = tree.getroot()
            
            # Remove namespace
            ns = {'maven': 'http://maven.apache.org/POM/4.0.0'}
            if root.tag.startswith('{'):
                ns['maven'] = root.tag[1:root.tag.index('}')]
                root = ET.fromstring(ET.tostring(root).replace(
                    root.tag[:root.tag.index('}')+1].encode(), b''
                ))
            
            self.graph.ecosystem = Ecosystem.MAVEN
            
            # Parse dependencies
            deps = root.findall('.//dependency', ns)
            for dep in deps:
                group_id = self._get_text(dep, 'groupId', ns)
                artifact_id = self._get_text(dep, 'artifactId', ns)
                version = self._get_text(dep, 'version', ns)
                scope = self._get_text(dep, 'scope', ns) or 'compile'
                
                if group_id and artifact_id:
                    dep_name = f"{group_id}:{artifact_id}"
                    dep_id = f"{dep_name}:{version or 'unknown'}"
                    
                    dependency = Dependency(
                        name=dep_name,
                        version=version or 'unknown',
                        ecosystem=Ecosystem.MAVEN,
                        path=str(path),
                        scope=scope,
                        direct=True
                    )
                    
                    self.graph.dependencies[dep_id] = dependency
                    self.graph.direct_dependencies.append(dep_id)
            
        except Exception as e:
            print(f"Error parsing Maven POM {path}: {e}")
    
    def _get_text(self, element, tag, ns=None):
        """Get text content from XML element."""
        if ns:
            elem = element.find(f'maven:{tag}', ns)
        else:
            elem = element.find(tag)
        return elem.text if elem is not None and elem.text else None
    
    def _parse_gradle_file(self, path: Path):
        """Parse Gradle build.gradle or build.gradle.kts file."""
        try:
            with open(path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            self.graph.ecosystem = Ecosystem.GRADLE
            
            # Simple regex-based parsing for dependencies
            # This is a simplified parser; a full implementation would use Gradle's parsing
            dependency_pattern = r"(?:implementation|api|compile|runtime|testImplementation)\s*\(?\s*['\"]([^'\"]+)['\"]"
            matches = re.findall(dependency_pattern, content)
            
            for match in matches:
                # Parse groupId:artifactId:version or just artifactId:version
                parts = match.split(':')
                if len(parts) >= 2:
                    if len(parts) == 2:
                        dep_name = parts[0]
                        version = parts[1]
                    else:
                        dep_name = f"{parts[0]}:{parts[1]}"
                        version = parts[2] if len(parts) > 2 else 'unknown'
                    
                    dep_id = f"{dep_name}:{version}"
                    
                    dependency = Dependency(
                        name=dep_name,
                        version=version,
                        ecosystem=Ecosystem.GRADLE,
                        path=str(path),
                        direct=True
                    )
                    
                    self.graph.dependencies[dep_id] = dependency
                    self.graph.direct_dependencies.append(dep_id)
                    
        except Exception as e:
            print(f"Error parsing Gradle file {path}: {e}")
    
    def _parse_npm_package_json(self, path: Path):
        """Parse npm package.json file."""
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            self.graph.ecosystem = Ecosystem.NPM
            
            # Parse dependencies
            all_deps = {}
            all_deps.update(data.get('dependencies', {}))
            all_deps.update(data.get('devDependencies', {}))
            all_deps.update(data.get('peerDependencies', {}))
            all_deps.update(data.get('optionalDependencies', {}))
            
            for name, version_spec in all_deps.items():
                # Normalize version (remove ^, ~, etc. for now)
                version = re.sub(r'^[\^~>=<]+', '', str(version_spec))
                dep_id = f"{name}:{version}"
                
                scope = 'dev' if name in data.get('devDependencies', {}) else 'runtime'
                
                dependency = Dependency(
                    name=name,
                    version=version,
                    ecosystem=Ecosystem.NPM,
                    path=str(path),
                    scope=scope,
                    direct=True,
                    metadata={'version_spec': version_spec}
                )
                
                self.graph.dependencies[dep_id] = dependency
                self.graph.direct_dependencies.append(dep_id)
                
        except Exception as e:
            print(f"Error parsing package.json {path}: {e}")
    
    def _parse_npm_lockfile(self, path: Path):
        """Parse npm package-lock.json file."""
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            self.graph.ecosystem = Ecosystem.NPM
            
            # Parse packages from lockfile
            packages = data.get('packages', {})
            if not packages:
                # Older format uses 'dependencies' at root
                packages = data.get('dependencies', {})
            
            def parse_package(pkg_name: str, pkg_data: dict, parent: Optional[str] = None):
                """Recursively parse package and its dependencies."""
                if pkg_name == '':
                    return  # Skip root package
                
                version = pkg_data.get('version', 'unknown')
                dep_id = f"{pkg_name}:{version}"
                
                if dep_id not in self.graph.dependencies:
                    dependency = Dependency(
                        name=pkg_name,
                        version=version,
                        ecosystem=Ecosystem.NPM,
                        path=str(path),
                        parent=parent,
                        direct=(parent is None),
                        metadata={'resolved': pkg_data.get('resolved'), 'integrity': pkg_data.get('integrity')}
                    )
                    
                    self.graph.dependencies[dep_id] = dependency
                    if parent is None:
                        self.graph.direct_dependencies.append(dep_id)
                    
                    # Recursively parse dependencies
                    deps = pkg_data.get('dependencies', {})
                    for dep_name, dep_version in deps.items():
                        # In lockfile v2+, dependencies are in packages with full path
                        # Try multiple possible keys
                        possible_keys = [
                            f"{pkg_name}/node_modules/{dep_name}" if pkg_name != '' else f"node_modules/{dep_name}",
                            f"node_modules/{dep_name}",
                            dep_name
                        ]
                        
                        found = False
                        for dep_key in possible_keys:
                            if dep_key in packages:
                                parse_package(dep_name, packages[dep_key], dep_id)
                                found = True
                                break
                        
                        # If not found in packages, it might be a version specifier
                        if not found and isinstance(dep_version, str):
                            # Create a minimal dependency entry
                            dep_id_nested = f"{dep_name}:{dep_version}"
                            if dep_id_nested not in self.graph.dependencies:
                                dependency_nested = Dependency(
                                    name=dep_name,
                                    version=dep_version,
                                    ecosystem=Ecosystem.NPM,
                                    path=str(path),
                                    parent=dep_id,
                                    direct=False
                                )
                                self.graph.dependencies[dep_id_nested] = dependency_nested
            
            # Start parsing from root dependencies
            root_deps = data.get('dependencies', {})
            for name, pkg_data in root_deps.items():
                parse_package(name, pkg_data)
            
        except Exception as e:
            print(f"Error parsing package-lock.json {path}: {e}")
    
    def _parse_yarn_lockfile(self, path: Path):
        """Parse Yarn yarn.lock file."""
        try:
            with open(path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            self.graph.ecosystem = Ecosystem.YARN
            
            # Yarn lockfile format is complex, simplified parsing
            # Pattern: "package-name@version-specifier": ...
            pattern = r'"([^@"]+)@([^"]+)":\s*\n\s*version\s+"([^"]+)"'
            matches = re.finditer(pattern, content)
            
            for match in matches:
                name = match.group(1)
                version_spec = match.group(2)
                version = match.group(3)
                
                dep_id = f"{name}:{version}"
                
                dependency = Dependency(
                    name=name,
                    version=version,
                    ecosystem=Ecosystem.YARN,
                    path=str(path),
                    direct=True,
                    metadata={'version_spec': version_spec}
                )
                
                self.graph.dependencies[dep_id] = dependency
                self.graph.direct_dependencies.append(dep_id)
                
        except Exception as e:
            print(f"Error parsing yarn.lock {path}: {e}")
    
    def _parse_python_requirements(self, path: Path):
        """Parse Python requirements.txt file."""
        try:
            with open(path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            
            self.graph.ecosystem = Ecosystem.PIP
            
            for line in lines:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                
                # Parse requirement line (package==version or package>=version, etc.)
                parts = re.split(r'[<>=!]+', line, 1)
                name = parts[0].strip()
                version = parts[1].strip() if len(parts) > 1 else 'unknown'
                
                dep_id = f"{name}:{version}"
                
                dependency = Dependency(
                    name=name,
                    version=version,
                    ecosystem=Ecosystem.PIP,
                    path=str(path),
                    direct=True
                )
                
                self.graph.dependencies[dep_id] = dependency
                self.graph.direct_dependencies.append(dep_id)
                
        except Exception as e:
            print(f"Error parsing requirements.txt {path}: {e}")
    
    def _parse_poetry_lock(self, path: Path):
        """Parse Poetry poetry.lock file."""
        try:
            with open(path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            self.graph.ecosystem = Ecosystem.POETRY
            
            # Poetry lockfile uses TOML format, simplified parsing
            # Look for [[package]] sections
            package_pattern = r'\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"'
            matches = re.finditer(package_pattern, content, re.MULTILINE)
            
            for match in matches:
                name = match.group(1)
                version = match.group(2)
                
                dep_id = f"{name}:{version}"
                
                dependency = Dependency(
                    name=name,
                    version=version,
                    ecosystem=Ecosystem.POETRY,
                    path=str(path),
                    direct=True
                )
                
                self.graph.dependencies[dep_id] = dependency
                self.graph.direct_dependencies.append(dep_id)
                
        except Exception as e:
            print(f"Error parsing poetry.lock {path}: {e}")
    
    def _parse_pipfile_lock(self, path: Path):
        """Parse Pipenv Pipfile.lock file."""
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            self.graph.ecosystem = Ecosystem.POETRY  # Similar to Poetry
            
            # Parse default and develop dependencies
            all_packages = {}
            all_packages.update(data.get('default', {}))
            all_packages.update(data.get('develop', {}))
            
            for name, pkg_info in all_packages.items():
                version = pkg_info.get('version', 'unknown').replace('==', '')
                dep_id = f"{name}:{version}"
                
                dependency = Dependency(
                    name=name,
                    version=version,
                    ecosystem=Ecosystem.POETRY,
                    path=str(path),
                    scope='dev' if name in data.get('develop', {}) else 'runtime',
                    direct=True
                )
                
                self.graph.dependencies[dep_id] = dependency
                self.graph.direct_dependencies.append(dep_id)
                
        except Exception as e:
            print(f"Error parsing Pipfile.lock {path}: {e}")
    
    def _parse_dotnet_csproj(self, path: Path):
        """Parse .NET .csproj file."""
        try:
            tree = ET.parse(path)
            root = tree.getroot()
            
            # Remove namespace
            ns = {'msbuild': 'http://schemas.microsoft.com/developer/msbuild/2003'}
            if root.tag.startswith('{'):
                ns['msbuild'] = root.tag[1:root.tag.index('}')]
            
            self.graph.ecosystem = Ecosystem.NUGET
            
            # Find PackageReference elements
            package_refs = root.findall('.//PackageReference', ns) or root.findall('.//PackageReference')
            
            for pkg_ref in package_refs:
                name = pkg_ref.get('Include') or pkg_ref.get('include')
                version = pkg_ref.get('Version') or pkg_ref.get('version') or 'unknown'
                
                if name:
                    dep_id = f"{name}:{version}"
                    
                    dependency = Dependency(
                        name=name,
                        version=version,
                        ecosystem=Ecosystem.NUGET,
                        path=str(path),
                        direct=True
                    )
                    
                    self.graph.dependencies[dep_id] = dependency
                    self.graph.direct_dependencies.append(dep_id)
                    
        except Exception as e:
            print(f"Error parsing .csproj {path}: {e}")
    
    def _parse_dotnet_packages_config(self, path: Path):
        """Parse .NET packages.config file."""
        try:
            tree = ET.parse(path)
            root = tree.getroot()
            
            self.graph.ecosystem = Ecosystem.NUGET
            
            # Find package elements
            packages = root.findall('.//package')
            
            for pkg in packages:
                id_attr = pkg.get('id')
                version = pkg.get('version', 'unknown')
                
                if id_attr:
                    dep_id = f"{id_attr}:{version}"
                    
                    dependency = Dependency(
                        name=id_attr,
                        version=version,
                        ecosystem=Ecosystem.NUGET,
                        path=str(path),
                        direct=True
                    )
                    
                    self.graph.dependencies[dep_id] = dependency
                    self.graph.direct_dependencies.append(dep_id)
                    
        except Exception as e:
            print(f"Error parsing packages.config {path}: {e}")


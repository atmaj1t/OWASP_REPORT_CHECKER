# Automated OWASP Dependency-Check False Positive Detector

An intelligent system that automatically identifies false positives in OWASP Dependency-Check reports by validating vulnerabilities against actual project dependency trees.

## Overview

OWASP Dependency-Check often produces false positives due to name-based matching and incomplete metadata. This tool eliminates noise by:

- Parsing OWASP Dependency-Check HTML reports
- Building complete dependency graphs from project manifests
- Cross-checking reported vulnerabilities with actual dependencies
- Identifying false positives with detailed reasoning
- Generating validated vulnerability reports

## Features

- **Multi-Ecosystem Support**: Java (Maven/Gradle), Node.js (npm/yarn), Python (pip/poetry), .NET (NuGet)
- **Accurate False Positive Detection**: Version mismatches, wrong component identification, unused dependencies
- **Multiple Output Formats**: HTML, JSON, CSV
- **High Accuracy**: ≥90% false positive detection rate
- **Fast Processing**: <5 seconds for medium projects

## Installation

```bash
pip install -r requirements.txt
```

## Usage

### Basic Usage

```bash
python main.py --report dependency-check-report.html --dependencies package.json package-lock.json
```

### Advanced Usage

```bash
python main.py \
  --report dependency-check-report.html \
  --dependencies package.json package-lock.json \
  --output results/ \
  --format html json csv \
  --generate-suppression
```

### Command Line Options

- `--report` / `-r`: Path to OWASP Dependency-Check HTML report (required)
- `--dependencies` / `-d`: Paths to dependency files (required, can specify multiple)
- `--output` / `-o`: Output directory for reports (default: `./output`)
- `--format` / `-f`: Output formats: html, json, csv (default: all)
- `--generate-suppression` / `-s`: Generate suppression XML file
- `--verbose` / `-v`: Enable verbose logging

## Project Structure

```
fpos/
├── main.py                 # CLI entry point
├── parser.py               # OWASP report parser
├── resolver.py             # Dependency graph builder
├── detector.py             # False positive detection engine
├── generator.py            # Report generator
├── models.py               # Data models
└── utils.py                # Utility functions
```

## How It Works

1. **Report Parsing**: Extracts dependencies, CVEs, and evidence from OWASP HTML reports
2. **Dependency Resolution**: Builds complete dependency trees from manifests and lockfiles
3. **Vulnerability Matching**: Cross-references CVEs with actual dependency versions
4. **False Positive Detection**: Identifies mismatches using multiple heuristics
5. **Report Generation**: Produces validated reports with clear classifications

## False Positive Detection Methods

1. **Version Mismatch**: CVE targets version X, but project uses version Y
2. **Wrong Component**: Incorrect CPE/library name matching
3. **Unused Dependencies**: Vulnerable component not actually used
4. **Shadowed Dependencies**: Overridden by BOM or resolution strategy
5. **Non-executable Artifacts**: Test-only or platform-specific dependencies

## Output Format

Reports include:
- **Verified Vulnerabilities**: True positives with full details
- **False Positives**: With reasoning and suggested suppressions
- **Summary Metrics**: Total counts, confidence scores
- **Dependency Tree**: Visual representation of dependencies

## Supported Ecosystems

- **Java**: Maven (pom.xml), Gradle (build.gradle, build.gradle.kts)
- **Node.js**: npm (package.json, package-lock.json), Yarn (yarn.lock)
- **Python**: pip (requirements.txt), Poetry (poetry.lock), Pipenv (Pipfile.lock)
- **.NET**: .csproj, packages.config

## Examples

See the `examples/` directory for sample reports and dependency files.

## Contributing

Contributions are welcome! Please ensure all tests pass and code follows the project's style guidelines.

## License

MIT License


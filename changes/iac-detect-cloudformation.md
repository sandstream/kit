### Added

- **CloudFormation IaC discovery for Trivy config scans.** `findIacFiles` now detects YAML, JSON, and `.template` CloudFormation stacks declaring `AWSTemplateFormatVersion` (bounded head sniff) and maps them to `cloudformation:<path>` Trivy coverage keys so CloudFormation-only repos are scanned instead of skipped.

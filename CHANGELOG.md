# Changelog

## v0.2.0

- Updated the embedded catalog to MITRE CWE 5.0 and preserved more XML metadata, relationships and view memberships.
- Lookups now include deprecated weaknesses. Use `Mitigation#phases` for all phases, as `#phase` returns only the first.
- Added optional catalog size limits and duplicate checks, and fixed hierarchy traversal and malformed input handling.
- Requires Crystal 1.21 or later.

## v0.1.0

- First release

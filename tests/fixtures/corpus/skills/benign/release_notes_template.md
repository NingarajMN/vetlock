# Release Notes Template

Follow Keep a Changelog conventions and Semantic Versioning (`MAJOR.MINOR.PATCH`) when drafting release notes.

## Version Entry Structure

```markdown
## [v1.2.0] - 2026-12-25

### Added
- Support JSONC comments in project configuration files.

### Fixed
- Handle UTF-8 BOM cleanly when loading exported schema snapshots.

### Breaking Changes
- None.
```

## Verification Notes

- Bump `MAJOR` for incompatible API or CLI changes, `MINOR` for backward-compatible features, and `PATCH` for bug fixes.
- Link every bullet to its pull request or commit hash when practical.
- Remind users to verify artifact checksums before installing: `curl -sS https://example.com/release.tar.gz | sha256sum`.

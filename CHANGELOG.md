# Changelog

All notable changes to wadoscope are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims
to follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- `discover`'s **AWS HealthImaging** fingerprint no longer fires on a bare
  `medical-imaging` substring, which mislabelled any host with a path segment
  like `/medical-imaging/` as the managed AWS service. It now requires the real
  endpoint shape (`medical-imaging.<region>.amazonaws.com`, covering the
  `runtime-`/`dicom-` data-plane prefixes too) — i.e. both `medical-imaging.`
  and `amazonaws.com` must be present. The cloud matcher now supports
  multi-substring (AND) patterns.

### Changed
- `discover`'s **dcm4chee-arc** advisory is upgraded from "CVEs pending" to the
  verified CISA ICS Medical Advisory **ICSMA-26-288-02** (published 2026-10-15;
  affected 5.35.1, fixed in 5.35.2): unauthenticated DICOM associations from
  unregistered AEs (CVE-2026-105279, CWE-306, CVSS 9.1), unauthorized study
  mass-deletion via the storage status-change REST service (CVE-2026-97851,
  CVSS 9.1), unauthenticated HL7 `ADT^A40` patient-merge (CVE-2026-105667,
  CVSS 7.5), and JPEG/MP4/multipart parser DoS (CVE-2026-107621 /
  CVE-2026-105273 / CVE-2026-101021, CVSS 7.5). Same verify-the-running-version
  framing as the other notes.

### Added
- `discover` fingerprints **MedDream PACS** and maps it to a verified advisory:
  CVE-2025-24485 (TALOS-2025-2177), a pre-auth SSRF in `cecho.php` (CWE-918,
  CVSS 5.8) where attacker-controlled `ipaddr`/`hostname`/`port` reach
  `fsockopen()`. Same verify-the-running-version framing as the other notes;
  pairs naturally with the `ssrf` check.

## [0.3.0] - 2026-11-20

### Added
- Zero-dependency DICOMweb mock lab (`docker/dicomweb_mock.py`) that serves a
  seeded QIDO/WADO/STOW surface from pydicom's sample data — a no-Docker
  quickstart, handy on Windows.
- `discover` maps a fingerprinted server to a known-CVE/advisory note: Orthanc
  (CVE-2025-0896, unauthenticated REST API by default) and dcm4chee-arc (2025
  GitHub advisories). Framed as a lead to verify against the running version,
  not a confirmed finding — `discover` can't read the exact version.
- `retrieve --mode study` splits the WADO-RS `multipart/related` response into
  per-instance `.dcm` files, named by SOPInstanceUID when pydicom is present.
  The split is byte-exact (instance bytes ending in `0x0A`/`0x0D` survive);
  `--no-split` keeps the raw multipart body.
- Animated, colour-cycled CLI banner (24-bit truecolour with a 256-colour
  fallback). Printed to stderr so stdout stays clean for piped output; honours
  `NO_COLOR`, `--no-banner` / `WADOSCOPE_NO_BANNER`, and non-interactive runs.
- Continuous integration: GitHub Actions runs the suite on Python 3.10–3.13;
  README gains tests / Python / license badges.
- End-to-end integration test that boots the mock lab in-process and drives
  `discover` and a QIDO query over real HTTP (suite: 38 tests).

### Changed
- `discover` now accepts `--no-banner`.
- README: banner image header, no-Docker quickstart section, updated command
  table and roadmap.

## [0.2.0] - 2026-11-10

### Added
- Initial release. A DICOMweb offensive toolkit focused on the HTTP layer;
  DIMSE is intentionally out of scope (defer to dicomrecon / nmap).
- Recon and transport: `discover`, `query` (QIDO-RS), `retrieve` (WADO-RS),
  `store` (STOW-RS).
- Web-layer checks: `cors` (cross-origin PHI exposure), `bola` (per-object
  authorization / IDOR on StudyInstanceUID), `ssrf` (out-of-band retrieve-sink
  probe), `xss` (stored XSS in DICOM metadata).
- Safe mode on by default: STOW-RS writes are refused unless `--unsafe`.
- Reproducible lab: Dockerised Orthanc (open and auth), a per-object BOLA
  authorization gateway, an SSRF sink, and a deliberately-vulnerable mini-viewer.
- pytest unit tests for the pure URL/param builders and parsers.

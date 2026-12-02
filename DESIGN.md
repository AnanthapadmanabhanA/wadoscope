# DESIGN — medical-protocol fingerprint → CVE recon tool (v1 scope)

*Status: proposal / pre-build. This document scopes a **new sibling tool** to
wadoscope. Nothing here is built yet.*

> Honesty first (same rule as the rest of this repo): this is a **tooling-gap**
> contribution, not a new attack class or a world-first concept. Commercial
> healthcare-CPS platforms (Forescout, Claroty, Asimily) already fingerprint
> medical devices and map CVEs. The gap this fills is a specific, unoccupied
> one: an **open-source, offensive, active, cross-medical-protocol**
> fingerprint-to-CVE tool built for a pentester's workflow. Every novelty claim
> in this doc should be re-verified with a fresh GitHub/PyPI sweep immediately
> before any public announcement.

---

## 1. What it is

A read-only **recon / fingerprint** tool for medical-protocol services. Point it
at a host; it identifies the **product and version** behind the service and
reports the **known CVEs** for that product/version — each one verified against a
primary source, and framed as *"confirm the version"* rather than a bald
"vulnerable."

Think **httpx / Wappalyzer for medical protocols**. It is the *recon* sibling to
wadoscope, which stays the DICOMweb *attack* tool. The two share code: this tool
imports wadoscope's existing DICOMweb discover/fingerprint as one of its modules.

It is a fingerprinter, not an exploit framework. It never writes, never stores,
never exploits. Read-only is a design invariant, not a default.

## 2. Why it's worth building

- Enumerating a medical service's product/version and cross-referencing CVEs is a
  **real, manual step** in PACS / medical-device pentests today. Demand is
  documented in public PACS-vulnerability alerts (HHS, AHA/FBI) and current
  medical-device pentest guides.
- The fingerprint surfaces are **standard-defined**, so this is technically sound
  rather than hopeful:
  - **DICOM (DIMSE):** Implementation Class UID (0002,0012) and Implementation
    Version Name (0002,0013), exchanged in the A-ASSOCIATE-AC — DICOM PS3.7
    §D.3.3.2.
  - **FHIR:** the `/metadata` CapabilityStatement carries `software.name`,
    `software.version`, and `fhirVersion` by spec.
  - **DICOMweb:** HTTP `Server` header + path/behaviour probes (already
    implemented in wadoscope).
- No open-source tool occupies this niche. The closest prior art is adjacent, not
  overlapping:
  - `tapirx` — passive, device-**model** only, no version, no CVE, dormant.
  - `medaudit` — HL7-only fuzz/DoS, no fingerprint, no CVE, dormant.
  - `nmap` + `vulners` — generic; no medical-protocol version depth, no curated
    medical product→CVE map.
  - `healthcarecli`, `dicom-hl7-mcp` — interop / dev / AI-integration tools, not
    security.
  - EMBA / cve-bin-tool — firmware-image SBOM scanners, not live-service recon.

## 3. v1 scope

### In scope (three protocols; two new modules + one reused)

| Module      | Signal (standard-backed)                                                                 | Build cost |
|-------------|-------------------------------------------------------------------------------------------|------------|
| **FHIR**    | `GET /metadata` → `software.name` + `software.version` + `fhirVersion` → product → CVE    | Low — one GET + JSON, reuses httpx. **Build first** (proves the pipeline end-to-end). |
| **DICOMweb**| Reuse wadoscope `discover` (Server header + path probe) → product → `advisory_for`        | ~free — import existing code |
| **DICOM DIMSE** | A-ASSOCIATE-RQ / C-ECHO → parse A-ASSOCIATE-AC → Impl Class UID + Version Name → product+version → CVE | Medium — the flagship; `pynetdicom`, isolated in this module |

### Out of scope for v1 (→ v2+)

- HL7 v2 over MLLP (weaker version leak; MSH parsing is a v2 module).
- Medical-IoT / proprietary device protocols.
- Passive / pcap mode.
- Cloud-DICOM auth-quirk fingerprinting.
- **Any exploitation.** Permanently out of scope — this tool stays read-only.

## 4. Architecture

Mirror wadoscope's conventions: pure, unit-testable parsers separated from the
thin network layer.

```
<tool>/
  core/
    target.py        # parse host:port / URL, protocol hints
    model.py         # ProductVersion, Advisory, Finding dataclasses
    match.py         # version-range matching (packaging / semver)
    report.py        # table / JSON / CSV  (reuse wadoscope.report where possible)
  fingerprint/
    fhir.py          # pure parser(capability_statement_json) -> ProductVersion
                     #   + thin probe(client) -> json
    dicomweb.py      # wraps wadoscope's discover/fingerprint
    dimse.py         # pure parser(a_associate_ac_bytes) -> ProductVersion
                     #   + thin probe(host, port) -> bytes   (pynetdicom)
  data/
    signatures.yaml  # fingerprint -> product
    advisories.yaml  # product -> [ {version_spec, cve/ghsa, summary, url, severity} ]
  cli.py
tests/               # feed canned bytes / canned JSON, assert product+version+CVE
lab/                 # Orthanc + dcm4chee + HAPI FHIR, reproducible demo
```

**Key design rules**

1. **Pure parsers.** Each `fingerprint/*.py` exposes a function that takes raw
   input (bytes or parsed JSON) and returns a `ProductVersion` — no network. The
   network probe is a separate thin function. Tests exercise the parser with
   canned input; no server required. (This is exactly how wadoscope's `cors` /
   `bola` checks are tested with a fake client.)
2. **Data-driven signatures.** `signatures.yaml` maps fingerprints to products,
   e.g. Implementation Class UID roots
   (`1.2.276.0.7230010.3.*` → DCMTK; the dcm4che and Orthanc roots; etc.) and
   FHIR `software.name` strings. Adding a product is a data edit, not a code
   change.
3. **Verified advisories only.** `advisories.yaml` holds *only* CVEs/GHSAs
   re-verified against a primary source before inclusion, each with its source
   URL. No memory-sourced or inferred entries, ever. Seed set (all previously
   verified in this project):
   - Orthanc — **CVE-2025-0896** (missing auth by default; CISA ICSMA-25-037-02)
   - dcm4chee-arc-light — 2025 GHSA advisories (unauth mass-deletion, parser DoS)
   - DCMTK — **CVE-2024-27628**, **CVE-2024-34509**
   - MedDream PACS — **CVE-2025-24485** (SSRF; Cisco Talos TALOS-2025-2177)
   - HAPI FHIR — re-verify a current advisory before adding
4. **Version matching is the valuable, hard part.** Use real version-range logic
   (`packaging` / semver). When the version is uncertain or the range can't be
   resolved, output *"product X vY (unconfirmed) — review these CVEs"* — never a
   bald "vulnerable." This restraint against false positives is the tool's main
   differentiator from noisy scanners, and the honest heart of any talk about it.
5. **Read-only safety.** Association + GET only. No C-STORE, no writes, no
   STOW. An authorized-testing banner prints on every run; polite timeouts.

## 5. Output

Per target: `protocol · product · version · confidence · matched CVEs (ID +
source URL + severity) · verify-note`. Formats: table (default), JSON, CSV —
reuse wadoscope's `report` layer.

## 6. Lab & tests

- **Lab:** reuse wadoscope's Orthanc container; add **dcm4chee** and **HAPI
  FHIR**. Point the tool at them → it prints product/version/CVEs. Fully
  reproducible, no external targets.
- **Unit tests:** feed canned A-ASSOCIATE-AC bytes and a canned CapabilityStatement
  JSON; assert the derived product, version, and CVE mapping. Pure-parser tests
  need no network — same pattern as the existing suite.

## 7. Build order (milestones)

1. **core/** — target parsing, `ProductVersion`/`Advisory`/`Finding` model,
   version-match, report.
2. **FHIR module** — cheapest path to a working end-to-end pipeline.
3. **DICOMweb module** — import wadoscope; nearly free.
4. **DIMSE module** — `pynetdicom`; the flagship fingerprint.
5. **Lab + tests + README + demo gif.**
6. **Final GitHub/PyPI novelty re-check** immediately before any announcement.

**Effort estimate:** FHIR + DICOMweb are roughly a weekend. The DIMSE
A-ASSOCIATE parsing and the curated, verified CVE map are the real work. An MVP
that fingerprints all three against the lab is a few focused weekends.

## 8. Relationship to wadoscope

- wadoscope stays the **DICOMweb offensive** tool (discover, query, retrieve,
  store, cors, bola, ssrf, xss). Its identity stays clean.
- This tool is the **cross-protocol recon/fingerprint** sibling. It *imports*
  wadoscope's DICOMweb fingerprint rather than duplicating it.
- Folding this into wadoscope instead of shipping a sibling is viable, but would
  blur wadoscope's "DICOMweb-only" scope — not recommended.

## 9. Honest headline (for a CFP, if it gets there)

*"The first open-source, offensive fingerprint-to-CVE across medical protocols"* —
automating a manual step in every PACS / medical-device pentest, with a
restraint-first approach to the version-match false-positive problem. Framed as a
tooling gap filled, never as a new attack class.

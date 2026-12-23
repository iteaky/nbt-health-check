# NBT Health Check
SwiftUI, iOS 17+. Local iPhone network route observation with NWPathMonitor, editable firmware label, manually recorded before/after checks, persistent notes and shareable text report.
No SSH client, network probing, vehicle commands, binary execution or configuration modifications. The Ethernet status is not proof of connectivity to a head unit.
Open NBTHealthCheck.xcodeproj in Xcode on a Mac. Choose your signing team under Signing & Capabilities, select your paired iPhone as the run destination, and use Run. A physical iPhone may require trust and Developer Mode. Compilation and physical-device testing are pending: a Mac with Xcode is required for verification.

## 0.2
- Three-tab navigation: manual diagnostics, release metadata catalog, local SHA-256 integrity checking.
- GitHub metadata refreshed only on user action; no package download or vehicle write capability.
- Snapshot labels as of 22 Dec 2026; release status and metadata do not establish firmware compatibility.
- Release selection is informational only. A matching SHA-256 establishes equality with the entered reference, not trust.
- Expanded manual checks include CarPlay, 6WB, HUD, rear camera, audio, and calls.

## 0.3
Persistent per-repository release metadata cache, exact release selection for comparison, manual before/after classifications and summary totals. Includes standalone Swift assertions covering all nine manual status pairs and malformed input. No vehicle changes, package installation, or access automation.

## 0.4 — Local virtual lab
A fully offline fictional state machine with a separate demo screen: choose one of three family labels and fictional DEMO revisions, exercise install/update/remove/rollback, inject simulated failure, preserve previous state on failure, and export a local event log. The records are not actual release packages and there is no vehicle connection, SSH, system configuration, or real installation. Lifecycle assertions run in CI along with diagnostic assertions.

## ENET diagnostics (experimental)
Separate read-only HSFZ tab for F-series: direct unicast to the wired gateway (default 169.254.1.1), VIN, integration-level raw data, head-unit identification/SVK, and fault records for NBT status mask 0C. No SSH, session transitions, reset, fault clearing or coding in this tab. The gateway IP is editable within the link-local IPv4 range; broadcast discovery is not implemented and would require additional iOS entitlement testing. Only ZGW and HU are checked, not a full ECU inventory. VIN is excluded from exported reports. Physical validation and firmware-specific decoders are pending.
Protocol references: https://github.com/rawmind0/rawenet/blob/master/docs/hsfz-protocol.md and https://emdzej.github.io/ediabasx-docs-sgbd/sgbd/nbt/ and https://emdzej.github.io/ediabasx-docs-sgbd/sgbd/f01/ .

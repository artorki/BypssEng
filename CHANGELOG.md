# 3.2.0

- Updated Xray outbound generation and added checks against the pinned Windows executable and data files.
- Matched direct and proxied HTTPS targets, corrected the Windows resolver baseline and separated DNS, TCP, TLS and WebSocket observations from actual proxy traffic.
- Added isolated profile tests, transfer checks, automatic recovery after child exit, and an optional two-host failover check.
- Added an offline installation check and a reproducible Windows build procedure. The Git tree excludes private configuration, runtime state and local test reports.

## Validation scope

The test suite passed 102 checks. Controlled fixtures exercised VMess, VLESS, REALITY, Shadowsocks and a Worker-compatible endpoint. A short live VLESS WebSocket/TLS test returned the expected response for all 42 HTTPS requests across two modes. Compatibility mode passed all seven quality checks. Native mode passed five. These results apply to the tested network and time window.

Controlled relay failover passed. Long-term reliability and failover between two independent remote servers remain unverified. Normal Windows system proxy changes were excluded from the live trials.

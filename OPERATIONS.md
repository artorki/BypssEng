# BypssEng setup and verification

Use Python 3.11 or later. From the source directory, install with `python -m pip install -e ".[dev]"`. For a regular install, use `python -m pip install .`. The optional `socks` extra supplies the SOCKS connector for callers of the subscription API.

## Version 3.1 measurement and learning

Each pass compares three HTTPS services in three rounds with system and alternate DNS. The client preserves the real hostname and validates certificates. It separates DNS, TCP, TLS and HTTP errors, compares outcomes within each round and reports contradictory observations. An alternate resolver can return the same address or a different CDN server. These comparisons establish associations only. Missing controls, portal responses and general outages limit attribution. Wilson intervals are descriptive because successive probes can share infrastructure.

The report contains an analysis section with findings, concurrent symptoms, alternative explanations and a routing recommendation. The highest observed impact drives the summary. Severity combines measured failure fractions and throughput deficits with ordinal impact for categorical observations. A target-specific 100 means that all paired attempts for that target failed while controls succeeded. It does not imply total Internet loss. A single failed download origin alongside successful independent controls no longer forces proxy activation.

**Calibration** requires independently confirmed cases. Run `bypsseng-cli --calibrate labels.jsonl` with one JSON object per line. Fields are `case_id` (unique per mechanism), `timestamp` (numeric UTC epoch), `mechanism` and `support` from the observation, and a Boolean `confirmed` from independent evidence. Use the same definition and sampling population across the file. A proxy working is insufficient ground truth. The command replaces the local calibration model. It uses isotonic regression, a chronological holdout, Brier loss against the training prevalence and a calibration-error gate. It requires at least 80 cases per mechanism plus class and support coverage. Rejected or absent models leave probabilities unset. No field labels are bundled.

**Planning** ranks compatible existing transports and profiles by recent trial results, network context, time to connect, speed, latency and disconnects. A sustained shift discounts history from before the change. Set `multi_config` to `auto` to let the planner consider both directions of two-hop personal chains and distinct-host pairs for balancing. The search considers up to six distinct personal hosts. Profiles reuse supported core settings and do not change server credentials or disable TLS validation. Verification measures connectivity, not visibility to a filtering system. Failed configuration, process, transfer and OS stages are distinguished.

**Longitudinal records** are local. Set `BYPSSENG_NETWORK` to a stable user-defined provider or network alias before starting if multiple networks share the same adapter. Without an alias the engine hashes active interface names, which cannot distinguish every provider. Normal mode records up to 90 days of direct and proxy measurements. `bypsseng-cli --trends` reads the existing database and prints summaries by UTC day and hour, limited to the latest 20,000 records per network and path. Anomaly flags compare each available metric to previous observations using median absolute deviation. Same-time-of-day history is preferred when available. Availability is the fraction of successful observations, not time-weighted uptime.

**Evaluation commands**

- `python -m bypsseng.validation --output policy.json` runs a seeded offline first-choice simulation. Every policy faces the same generated outcomes and learns only from its own choices. Intervals resample whole runs. Results cannot predict performance on an unknown provider.
- `python -m bypsseng.validation --replay network_report.json --output replay.json` reclassifies a saved diagnostic without accessing the network.
- `python -m bypsseng.validation --proxy-port 10809 --rounds 5 --spacing 10 --output quality.json` tests an already running HTTP proxy on loopback using real public targets. Substitute the actual port. The benchmark makes HTTPS requests and bounded downloads. It does not install a proxy, modify the OS, or enroll a new service.

## Start with a diagnostic pass

Run `python BypssEng.py --diagnose-only` or `bypsseng-cli --diagnose-only`. The dashboard launcher accepts the same flag and exits without starting a web server. The only application output file is `network_report.json`. The probes use real DNS, HTTP, HTTPS, ICMP, TCP and UDP traffic, including public services and bandwidth downloads. A complete speed test can transfer about 36 MB at default settings. The default diagnosis deadline is 45 seconds.

Each layer records its observations, control where applicable, confidence, severity and sample results. The headline score is the highest observed impact on a 0–100 ordinal scale. Unknown measurements are listed separately and have no numeric impact. Confidence is a heuristic for the observation. It cannot identify a filtering operator or prove a mechanism. HTTPS failures can have other causes. The independent UDP check requires a matching response as described in [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000#section-17.2.1). Silence is inconclusive. The application does not intercept system packets.

## Configure normal use

Run one instance with `python run_dashboard.py` or `bypsseng-dashboard` for the loopback dashboard. The CLI is `python BypssEng.py` or `bypsseng-cli`. Normal operation can change OS proxy settings and route traffic through third parties. Only applications that honor those settings will use the proxy.

- Source runs use `bypsseng/Data`. Installed runs use `~/.bypsseng`. Override with `BYPSSENG_DATA`. Keep this directory private. The config contains credentials and subscriptions. Temporary trial files may survive an abrupt machine shutdown.
- Put `cnfg.json` in that directory. A source run reads the root legacy file if no runtime file exists. Its `configs` list is treated as personal entries. Review provenance before use. Legacy data is never written back to the root file. Installed wheels contain no user entries.
- Place trusted binaries in `bypsseng/bin` or set `BYPSSENG_BIN`. The engine also checks PATH. No executables are bundled or downloaded at startup. A candidate is eligible only if its required binaries match the manifest or a trusted SHA-256 value in `binary_sha256`. The release pins the Windows x64 Xray archive and its executable and data files. Some other entries still have placeholder URLs. Obtain expected digests independently from trusted releases. Restart after changing components. Keys include `xray`, `hysteria`, `tuic`, `naive`, `tor`, `snowflake`, `lyrebird`, `psiphon` and `dnstt-client`. Optional Xray geographic databases must match `geoip` and `geosite` digests alongside the executable.
- The following fields can be merged into an existing file. Preserve any existing entries and keys.

```json
{
  "personal_configs": [],
  "subscription_urls": [],
  "allow_public_feeds": false,
  "allow_warp_registration": false,
  "multi_config": "off",
  "binary_sha256": {}
}
```

HTTPS subscriptions are explicit inputs. Redirects are disabled. Refresh retains the last usable cache per source when a download fails or returns no valid links. The dashboard adds sources. Remove a URL from the file while stopped to deactivate its cache. Public feed entries are separate and disabled by default. Public proxies can observe traffic metadata. Registration is a separate opt-in and can create a third-party account.

The selector ranks endpoints using recent verified trials for similar network observations. Personal entries receive a preference. A TCP latency check alone cannot establish proxy health. Set `multi_config` to `balance` or `chain` for an optional trial with a pair of compatible personal Xray entries. Individual trials remain available. Xray transport fields follow the [transport configuration reference](https://xtls.github.io/en/config/transport.html) and [HTTPUpgrade settings](https://xtls.github.io/en/config/transports/httpupgrade.html). Compatibility depends on the installed core and remote peer.

## Acceptance and recovery

The default trial requires at least two of three expected HTTP 204 responses, including failed Google or YouTube targets from diagnosis. A bounded binary transfer must reach 500 kbps and probe p95 must be at most 3 seconds. With only three probes this percentile is the slowest successful response. These are initial acceptance thresholds, not a long-term speed estimate. See `bypsseng/config/models.py`. Monitoring waits at most 20 seconds between health checks, repeats transfers after 10 minutes and rechecks after a failure. A child exit wakes the monitor immediately. Two consecutive traffic failures or an exited child trigger one fast selection on the same network before a full diagnosis. A network change always returns to diagnosis. The report includes uptime, disconnects and recovery time when available.

Use Ctrl+C for shutdown. A trial uses isolated files, ports and processes until verified. Original system proxy values are journaled before changes. A normal restart attempts recovery after an interrupted run. Keep `state.json` until recovery succeeds. Diagnostic mode never performs recovery. If the OS rejects restoration, check the saved settings before making manual changes.

## Validation boundaries

Run `python -m pytest -q -W error`. Tests use synthetic configs, mock OS settings, in-memory SQLite, loopback HTTP servers and a disposable local child process. The dashboard tests check API access, credential exclusion and authenticated export. The wheel smoke check installs into a separate directory, verifies assets and invokes both console commands with `--help`.

Live censorship attribution, external-core compatibility, macOS and Linux desktop integration, reboot recovery, sustained international throughput and detection resistance require separate field validation. No endpoint or generated profile is guaranteed to remain accessible.


## Xray and live validation in 3.1.1

Xray v26.12.22 for Windows x64 runs the VLESS, VMess and Shadowsocks entries tested here. Use the [official Windows archive](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22). The installer verifies the archive and its four extracted files against pinned SHA-256 values. It accepts an identical installation and refuses to replace a different one. A custom executable digest can override the shipped pin, so use a trusted configuration. The wheel excludes executables, databases and personal data.

```powershell
python -m bypsseng.install_xray .\Xray-windows-64.zip
python -m bypsseng.field --live --jobs 2 --output .\personal-results.json
```

Use a new report filename each time. The second command contacts the three public HTTPS targets directly before and after the run. It tries only personal VLESS with TLS or REALITY, supported encrypted VMess and AEAD Shadowsocks entries. The current VLESS adapter requires TLS or REALITY and accepts REALITY over TCP. It leaves plaintext VLESS offline. It never turns off certificate validation. Use `--only 1 3` to select one-based entries and `--profile compatibility` to repeat a TLS trial. For failed coverage, a separate seven-second check tests the configured transport up to TCP, TLS or the HTTP WebSocket upgrade as applicable. HTTP 101 alone does not establish proxy transit. The report omits addresses, config strings and credentials. A qualifying trial may download several MB. Use one job for speed comparisons. No Windows proxy changes are made.

For the isolated tests from the source directory, use `python -m validation.offline --fault client --output client-test.json` and repeat with `--fault relay` and a fresh path. These use temporary localhost credentials, a process-local certificate and two Xray relays restricted to the test HTTPS listener. The separate `python -m validation.control --live --output live-control.json` exercises the public targets via disposable loopback relays with direct internet egress. Its rates describe the underlying connection. Synthetic traffic never establishes remote proxy performance.


## Windows 3.2.0

The portable Windows archive includes the runtime, dashboard and pinned Xray components. Extract the entire folder and run `BypssEng.exe --self-test`. The self-test checks local components and an ephemeral authenticated dashboard without loading personal profiles or changing proxy settings. Use `BypssEng.exe --field --live --output results.json` for an isolated trial of eligible personal profiles. Use `--worker` to include the separately configured Worker. Test results distinguish TCP, TLS and WebSocket errors from unsuccessful end-to-end traffic. A separate transport control uses the system TLS stack and can differ from the Xray connection. It never follows a redirect. A successful test requires actual HTTPS transit and a qualifying download. Start the dashboard with `BypssEng.exe` after checking the profiles.

Default direct monitoring performs lightweight HTTPS checks every two minutes, returning to a full diagnosis after 30 minutes, a change of network or a failed recheck. The dashboard's encrypted entry test uses an isolated local client. Unsupported entries can show TCP timing only. Unencrypted VLESS entries are kept offline. The HTTPS measurements include establishing the tunnel. Test throughput measures received payload over elapsed time.

For a source build, run `python -m validation.offline --fault protocols --output protocols.json` to exercise the synthetic protocol fixtures. Build the Windows archive and wheel with `python -m validation.build_windows` on Windows x64 using Python 3.12, PyInstaller 6, setuptools, wheel, the project dependencies and the pinned archive under `bypsseng/Data/xray-release-26.12.22/`. The build refuses to overwrite an existing release ZIP. Keep checksums alongside the artifacts.


Use --verify-failover with the live field command to require two verified, distinct host names or addresses. It retests the fastest two passing hosts, checks each six times at five-second intervals, stops only the isolated primary client and measures recovery through the second. It writes a report and exits with code 2 if verification fails or there are too few passing hosts. Distinct names alone cannot establish independent network paths. This is a short test and can download additional speed samples.

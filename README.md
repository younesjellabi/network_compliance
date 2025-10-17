# Network Compliance Toolkit

Utilities for analysing campus device configuration backups. The initial focus is
on HTTP compliance for CUAC switches, but the tooling now supports any campus
folder and future rule sets.

## Prerequisites

- Python 3.10+ (tested with Python 3.13.2)
- PowerShell when working on Windows
- TextFSM (`pip install -r requirements.txt`)

## Environment Setup

```powershell
py -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
```

After activating the virtual environment install the project dependencies:

```powershell
pip install -r requirements.txt
```

This brings in TextFSM, which powers the configuration parsers.

## Generate an HTTP compliance report

```powershell
.\\.venv\\Scripts\\python.exe scripts\\generate_http_compliance_report.py --config-root campus\\france --device-filter cuac
```

The script scans the requested folder (recursively), filters device files by the
provided substring (omit `--device-filter` to analyse everything), and evaluates
the chosen rule set. Results are written to `reports\http_compliance_report.csv`
by default, with the following columns:

- `device`: configuration filename (relative to the chosen root)
- `overall_compliance`: `compliant` only when both HTTP and HTTPS checks pass
- `http_compliance`: HTTP-specific status based on `ip http` directives
- `https_compliance`: HTTPS-specific status based on `ip http secure-server`
- `http_server_enabled`: `yes` when the effective configuration leaves `ip http server` enabled
- `http_active_session_none`: `yes` when the required `ip http active-session-modules none` directive is present and not negated
- `https_disabled`: `yes` when HTTPS is explicitly disabled via `no ip http secure-server`
- `http_missing`: directives required for HTTP compliance but not satisfied
- `https_missing`: directives required for HTTPS compliance but not satisfied

Additional options:

- `--ruleset`: select the compliance rule bundle (currently `http-services`)
- `--output`: change the CSV destination
- `--device-filter`: adjust the filename substring filter (defaults to `cuac`)
- `--all-devices`: ignore filename filtering and analyse every configuration

### Default HTTP rule set

The bundled `http-services` rules classify devices as follows:

- **HTTP compliance**: the configuration must enable `ip http server` **and**
  include `ip http active-session-modules none` (or `non`). If the server is
  disabled (`no ip http server`) or the session restriction is missing, the
  device is marked `non-compliant` for HTTP.
- **HTTPS compliance**: HTTPS must be explicitly disabled with `no ip http secure-server`.
  If the line is missing or `ip http secure-server` (or `ip http secure-server active`)
  appears, the device is `non-compliant` for HTTPS.

`overall_compliance` equals `compliant` only when both categories are compliant.

### Analyse multiple countries

The tool accepts any root directory. To evaluate every campus stored under
`campus/` and produce one merged report:

```powershell
.\\.venv\\Scripts\\python.exe scripts\\generate_http_compliance_report.py --config-root campus --device-filter cuac --output reports\\campus_http_compliance_report.csv
```

Use `--all-devices` if you want to include every configuration file regardless of
its filename.

## Fetch CVEs by CPE

The standalone script `fetch_cves_by_cpe_final_filtered.py` queries the NVD API
and optionally Cisco OpenVuln, exploding each CVE by affected CPE. To configure:

1. Copy `.env.example` to `.env` and populate your real `NVD_API_KEY`
   (and Cisco credentials if needed). Keep the `.env` file local—never commit
   secrets.
2. Install the script requirements:

   ```powershell
   pip install nvdlib python-dotenv pandas requests
   ```

3. Run the tool with either a single CPE or a device inventory CSV:

   ```powershell
   python fetch_cves_by_cpe_final_filtered.py --cpe-match "cpe:2.3:o:cisco:ios:*:*:*:*:*:*:*:*" --output-csv ios.csv
   ```

Key updates:

- Version range flags now map cleanly onto the NVD query parameters (`versionStart` /
  `versionEnd`) with matching `--version-*-type` controls for `including` vs `excluding`.
- Modified-date filters (`--mod-*` / `--modified-last-days`) operate on the
  locally cached CVE data.

### Run the CVE fetcher

From PowerShell, call the script with `py -3` (or your active Python) and supply a target CPE plus an output file. The `--severity` flag defaults to `HIGH CRITICAL`, but you can expand it to include other levels as needed.

```powershell
py -3 fetch_cves_by_cpe_final_filtered.py --cpe-match "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*" --output-csv reports\pan_os_all.csv --severity HIGH CRITICAL
```

Common scenarios (adjust the `--output-csv` name to suit your workflow):

- Palo Alto PAN-OS (all versions): `--cpe-match "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*"`
- Palo Alto PAN-OS 10.2.12-h2 specifically: `--cpe-match "cpe:2.3:o:paloaltonetworks:pan-os:10.2.12:h2:*:*:*:*:*:*"`
- Fortinet FortiOS (all versions): `--cpe-match "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"`
- Cisco Identity Services Engine: `--cpe-match "cpe:2.3:a:cisco:identity_services_engine:*:*:*:*:*:*:*:*"`
- Cisco Adaptive Security Appliance (ASA): `--cpe-match "cpe:2.3:a:cisco:adaptive_security_appliance_software:*:*:*:*:*:*:*:*"`
- Cisco NX-OS: `--cpe-match "cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*"`
- ArubaOS (all versions): `--cpe-match "cpe:2.3:o:aruba_networks:arubaos:*:*:*:*:*:*:*:*"`

Need to limit the query to a version range? Add `--version-start`, `--version-end`, and their corresponding `--version-*-type` flags. For example, to capture FortiOS releases from 7.2.0 up to (and including) 7.2.6:

```powershell
py -3 fetch_cves_by_cpe_final_filtered.py --cpe-match "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*" --version-start 7.2.0 --version-end 7.2.6 --output-csv reports\fortios_7.2.x.csv
```

Want to stop *before* a boundary version? Flip the relevant boundary to `excluding`. This example scans PAN-OS 10.0.0 up to (but not including) 10.2.12:

```powershell
py -3 fetch_cves_by_cpe_final_filtered.py --cpe-match "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*" --version-start 10.0.0 --version-end 10.2.12 --version-end-type excluding --output-csv reports\pan_os_10.0-10.2.11.csv
```

Date filters follow the same pattern. Use `--pub-start-date`, `--pub-end-date`, or the modified-date equivalents to keep the feed fresh—for instance, to fetch only CVEs published in 2025 for Cisco ISE:

```powershell
py -3 fetch_cves_by_cpe_final_filtered.py --cpe-match "cpe:2.3:a:cisco:identity_services_engine:*:*:*:*:*:*:*:*" --pub-start-date 2025-01-01 --output-csv reports\cisco_ise_2025.csv
```

### IP Fabric inventory integration

If you have an IP Fabric export at `ipfabric/full_ipfabric_devices.csv`, you can automatically map each device/version to the relevant CPE and capture its High/Critical exposure:

```powershell
py -3 scripts\generate_ipfabric_vulnerability_report.py --inventory-csv ipfabric\full_ipfabric_devices.csv --output-csv reports\ipfabric_vulnerability_report.csv
```

The command reuses the CVE fetcher under the hood, deduplicates vendor/version lookups, and appends two columns to the inventory:

- `Vulnerable`: `Yes` when at least one matching High/Critical CVE is returned, `No` when none are found, `Unknown` when the device could not be mapped to a supported CPE/version pair.
- `CVE`: semicolon-separated list of all returned CVEs (High + Critical).
- `CVE_HIGH`: just the High findings.
- `CVE-ID_9`: the Critical findings (CVSS ≥ 9.x).
- `CVSS_9`: `Yes` when any `CVE-ID_9` entry is present, otherwise `No`.

Tune the scope with the optional `--severity` and `--limit` flags, or point `--inventory-csv` at a trimmed sample while testing. Cached lookups mean repeated version combinations only hit the NVD API once.

Each run also produces `reports\ipfabric_unique_versions.csv`, summarising every `(CPE, normalised version)` pair and the device count using it—handy to audit the scope before kicking off a full fetch. By default query results are cached under `cache\nvd`; clear a single entry with `--refresh-cache` or relocate the cache via `--cache-dir`.

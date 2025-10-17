# fetch_cves_by_cpe_final_filtered.py (v3 - Exploding CPEs with Workaround)

import nvdlib
import argparse
import logging
import pandas as pd
import sys
from dotenv import load_dotenv
import os
from datetime import datetime, timedelta, timezone
import requests  # For exception handling

# --- Configuration ---
load_dotenv()
logging.basicConfig(level=logging.INFO, format='%(levelname)s: [%(funcName)s:%(lineno)d] %(message)s')
NVD_API_KEY = os.getenv('NVD_API_KEY')
if not NVD_API_KEY: logging.warning("NVD_API_KEY not set/found.")
API_DELAY = 6 if not NVD_API_KEY else 1

# --- Date Formatting Helper ---
def format_date_for_nvd(date_str):
    if not date_str: return None
    try: datetime.strptime(date_str, '%Y-%m-%d'); return date_str
    except ValueError: logging.error(f"Invalid date format: '{date_str}'. Use YYYY-MM-DD."); return None

# --- CPE Mapping Helper ---
def get_cpe_match_string(manufacturer, platform):
    """Return a virtualMatchString for a given manufacturer/platform."""
    manufacturer = str(manufacturer).lower()
    platform_lower = str(platform).lower()

    mappings = [
        (['palo alto', 'paloaltonetworks', 'paloalto'], ['pan-os', 'panos'],
         'cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*'),
        (['fortinet'], ['fortios', 'fortigate', 'fortiwifi'],
         'cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*'),
        (['cisco'], ['identity services engine', 'ise'],
         'cpe:2.3:a:cisco:identity_services_engine:*:*:*:*:*:*:*:*'),
        (['cisco'], ['adaptive security appliance software', 'asa'],
         'cpe:2.3:a:cisco:adaptive_security_appliance_software:*:*:*:*:*:*:*:*'),
        (['checkpoint'], ['gaia os', 'gaia'],
         'cpe:2.3:o:checkpoint:gaia_os:*:*:*:*:*:*:*:*'),
        (['juniper'], ['junos'],
         'cpe:2.3:o:juniper:junos:*:*:*:*:*:*:*:*'),
        (['cisco'], ['ios xe', 'iosxe'],
         'cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*'),
        (['cisco'], ['nx-os', 'nxos'],
         'cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*'),
        (['f5'], ['tmos', 'big-ip'],
         'cpe:2.3:o:f5:tmos:*:*:*:*:*:*:*:*'),
        (['arista'], ['eos'],
         'cpe:2.3:o:arista:eos:*:*:*:*:*:*:*:*'),
        (['aruba', 'aruba networks', 'hpe'], ['arubaos', 'aruba-os', 'aruba-iap', 'instant'],
         'cpe:2.3:o:aruba_networks:arubaos:*:*:*:*:*:*:*:*'),
        (['tufin'], ['securetrack'],
         'cpe:2.3:a:tufin:securetrack:*:*:*:*:*:*:*:*'),
        (['cisco'], ['ios'],
         'cpe:2.3:o:cisco:ios:*:*:*:*:*:*:*:*'),
        (['riverbed'], ['steelhead'],
         'cpe:2.3:o:riverbed:steelhead:*:*:*:*:*:*:*:*'),
    ]

    for manu_keys, plat_keys, cpe in mappings:
        if any(k in manufacturer for k in manu_keys) and any(k in platform_lower for k in plat_keys):
            return cpe

    logging.warning(
        "No CPE mapping found for Manufacturer='%s', Platform='%s'.",
        manufacturer,
        platform,
    )
    return None


def normalize_version_value(value):
    """Coerce version cells from CSV/CLI into clean strings or None."""
    if value is None:
        return None
    if isinstance(value, float) and pd.isna(value):
        return None
    value = str(value).strip()
    return value or None


def normalize_version_type(value, default="including"):
    """Validate version boundary type, falling back to a safe default."""
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return default
    candidate = str(value).strip().lower()
    return candidate if candidate in {"including", "excluding"} else default

# --- Argument Parser ---
def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Fetch NVD CVEs filtered by CPE or device CSV, apply local filters, save to CSV.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python fetch_cves_by_cpe_final_filtered.py --cpe-match 'cpe:2.3:o:cisco:ios:*:*:*:*:*:*:*:*' --output-csv ios.csv\n"
            "  python fetch_cves_by_cpe_final_filtered.py --device-csv devices.csv --output-csv results.csv\n"
            "  # devices.csv must contain Manufacturer and Platform columns"
        ),
    )
    parser.add_argument('--cpe-match', help="CPE match string for NVD query.")
    parser.add_argument('--device-csv', help="CSV with Manufacturer and Platform columns for batch queries.")
    parser.add_argument('--output-csv', required=True, help="Path to save the filtered CVE data.")
    parser.add_argument('--severity', nargs='+', choices=['LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'ALL'], default=['HIGH', 'CRITICAL'], help="Severity levels to KEEP after fetching.")
    parser.add_argument('--version-start', help="Start version for NVD CPE match query.")
    parser.add_argument('--version-start-type', choices=['including', 'excluding'], default='including')
    parser.add_argument('--version-end', help="End version for NVD CPE match query.")
    parser.add_argument('--version-end-type', choices=['including', 'excluding'], default='including')
    parser.add_argument('--limit', type=int, default=0, help="Max CVEs to fetch from NVD (0 for all).")
    parser.add_argument('--pub-start-date', help="Filter locally: Published ON or AFTER this date (YYYY-MM-DD).")
    parser.add_argument('--pub-end-date', help="Filter locally: Published ON or BEFORE this date (YYYY-MM-DD).")
    parser.add_argument('--published-last-days', type=int, help="Filter locally: Published in last X days.")
    parser.add_argument('--mod-start-date', help="Filter locally: Modified ON or AFTER this date (YYYY-MM-DD).")
    parser.add_argument('--mod-end-date', help="Filter locally: Modified ON or BEFORE this date (YYYY-MM-DD).")
    parser.add_argument('--modified-last-days', type=int, help="Filter locally: Modified in last X days.")
    args = parser.parse_args()
    if not args.cpe_match and not args.device_csv:
        parser.error("Either --cpe-match or --device-csv must be provided.")
    if (args.version_start and not args.version_end) or (not args.version_start and args.version_end):
        parser.error("--version-start and --version-end must be used together.")
    if args.limit < 0: parser.error("--limit cannot be negative.")
    if args.published_last_days and (args.pub_start_date or args.pub_end_date): parser.error("Cannot use --published-last-days with --pub-start-date or --pub-end-date.")
    if args.modified_last_days and (args.mod_start_date or args.mod_end_date): parser.error("Cannot use --modified-last-days with --mod-start-date or --mod-end-date.")
    args.severity = [s.upper() for s in args.severity];
    if 'ALL' not in args.severity and not args.severity: parser.error("Severity list cannot be empty unless 'ALL' is specified.")
    return args

# --- Data Extraction Function (REVISED FOR EXPLODING ROWS AND WORKAROUND) ---
def extract_cve_data(cve):
    """
    Extracts fields from an nvdlib CVE object.
    Returns a LIST of dictionaries, one for each affected CPE configuration found.
    Includes workaround for nvdlib CPE typing issue.
    """
    cve_id = getattr(cve, 'id', "N/A")
    output_rows = []

    # --- Get Base CVE Info Once ---
    description = ""; published = None; modified = None; severity = "N/A"; score = "N/A"; score_version = "N/A"
    if hasattr(cve, 'descriptions') and cve.descriptions: description = next((d.value for d in cve.descriptions if d.lang == "en"), (cve.descriptions[0].value if cve.descriptions else ""))
    if hasattr(cve, 'score') and isinstance(cve.score, list) and len(cve.score) >= 3: score_version, score_val, severity_val = cve.score[0], cve.score[1], cve.score[2]; score_version=score_version or ""; score=score_val if score_val is not None else "N/A"; severity=severity_val or "N/A"
    published = getattr(cve, 'published', None); modified = getattr(cve, 'lastModified', None)

    base_info = {
        "CVE_ID": cve_id, "Published_Date": published, "Modified_Date": modified,
        "Severity": severity, "Score": score, "Score_Version": score_version,
        "Description": description
    }

    # --- Process Affected Configurations (CPEs) ---
    affected_configs_found = False
    if hasattr(cve, 'cpe') and cve.cpe and isinstance(cve.cpe, list):
        logging.debug(f"[{cve_id}] Processing {len(cve.cpe)} items in cve.cpe list...")
        for i, entry in enumerate(cve.cpe):
            cpe_info = {"Affected_CPE": None, "CPE_Parse_Status": "OK"}
            criteria = None
            is_dict = isinstance(entry, dict)

            try:
                if is_dict:
                    # Expected path: entry is a dictionary
                    criteria = entry.get('criteria')
                    if criteria:
                        cpe_info["Affected_CPE"] = criteria
                        cpe_info["Vulnerable"] = entry.get("vulnerable") # Capture vulnerable status
                        # Get version ranges if they exist
                        cpe_info["VersionStartIncluding"] = entry.get("versionStartIncluding")
                        cpe_info["VersionEndIncluding"] = entry.get("versionEndIncluding")
                        cpe_info["VersionStartExcluding"] = entry.get("versionStartExcluding")
                        cpe_info["VersionEndExcluding"] = entry.get("versionEndExcluding")
                    else:
                        cpe_info["CPE_Parse_Status"] = "Entry is dict but no criteria"
                        logging.warning(f"[{cve_id}] CPE entry {i} is dict but missing 'criteria'.")

                elif hasattr(entry, 'criteria'):
                    # Workaround path: entry is likely nvdlib.CVE object but has attributes
                    logging.warning(f"[{cve_id}] Applying workaround for cve.cpe item {i}. Expected dict, got {type(entry)}.")
                    criteria = getattr(entry, 'criteria', None)
                    if criteria:
                         cpe_info["Affected_CPE"] = criteria
                         cpe_info["Vulnerable"] = getattr(entry, "vulnerable", None)
                         cpe_info["VersionStartIncluding"] = getattr(entry, "versionStartIncluding", None)
                         cpe_info["VersionEndIncluding"] = getattr(entry, "versionEndIncluding", None)
                         cpe_info["VersionStartExcluding"] = getattr(entry, "versionStartExcluding", None)
                         cpe_info["VersionEndExcluding"] = getattr(entry, "versionEndExcluding", None)
                         cpe_info["CPE_Parse_Status"] = "WORKAROUND_APPLIED"
                    else:
                        cpe_info["CPE_Parse_Status"] = "Workaround failed - no criteria attr"
                        logging.warning(f"[{cve_id}] Workaround failed for item {i}. Could not get 'criteria' attribute.")
                else:
                    # Cannot process this entry
                    cpe_info["CPE_Parse_Status"] = f"UNEXPECTED_TYPE_{type(entry).__name__}"
                    logging.warning(f"[{cve_id}] Skipping cve.cpe item {i}. Unexpected type: {type(entry)}.")
                    continue # Skip to next entry

                # If we successfully got a CPE string, create a row
                if cpe_info["Affected_CPE"]:
                    row = base_info.copy()
                    row.update(cpe_info) # Add the extracted CPE details
                    output_rows.append(row)
                    affected_configs_found = True

            except Exception as e:
                 logging.error(f"[{cve_id}] Error processing CPE entry {i} (type: {type(entry)}): {e}")
                 # Create a row indicating the error for this specific entry? Maybe too verbose.

    # If no CPE configurations were successfully processed, add a single row for the CVE without CPE info
    if not affected_configs_found:
         logging.debug(f"[{cve_id}] No valid/parseable CPE configurations found for this CVE.")
         row = base_info.copy()
         row.update({ # Add empty/NA CPE columns
             "Affected_CPE": None, "CPE_Parse_Status": "NO_VALID_CPE_FOUND",
             "Vulnerable": None, "VersionStartIncluding": None, "VersionEndIncluding": None,
             "VersionStartExcluding": None, "VersionEndExcluding": None
         })
         output_rows.append(row)

    return output_rows


# --- Main Logic ---
def fetch_and_filter(args, cpe_match, version_start=None, version_start_type='including', version_end=None, version_end_type='including'):
    """Fetch CVEs for a single CPE match and apply local filters."""
    version_start = normalize_version_value(version_start)
    version_end = normalize_version_value(version_end)
    version_start_type = normalize_version_type(version_start_type, args.version_start_type)
    version_end_type = normalize_version_type(version_end_type, args.version_end_type)

    search_kwargs = {'virtualMatchString': cpe_match}
    logging.info(f"Primary NVD filter: {cpe_match}")
    if version_start:
        search_kwargs['versionStart'] = version_start
        search_kwargs['versionStartType'] = version_start_type
    if version_end:
        search_kwargs['versionEnd'] = version_end
        search_kwargs['versionEndType'] = version_end_type
    if version_start or version_end:
        logging.info(
            "Applying NVD version filters: start=%s (%s) end=%s (%s).",
            version_start or "None",
            version_start_type,
            version_end or "None",
            version_end_type,
        )

    # --- Fetch CVEs (No Date/Severity filters here) ---
    effective_limit = args.limit if args.limit > 0 else None
    logging.info(
        f"Initiating NVD search (fetching ALL severities/dates): {search_kwargs}, Limit: {effective_limit or 'All'}"
    )
    try:
        results_generator = nvdlib.searchCVE(
            **search_kwargs, key=NVD_API_KEY, delay=API_DELAY, limit=effective_limit
        )
        fetched_cves = list(results_generator)
        logging.info("Fetched %d raw CVEs from NVD.", len(fetched_cves))
    except requests.exceptions.HTTPError as e:
        logging.error(
            "HTTP Error from NVD API: %s %s for URL %s",
            e.response.status_code,
            e.response.reason,
            e.request.url,
        )
        return pd.DataFrame()
    except ValueError as e:
        logging.error("ValueError in NVD search: %s", e)
        return pd.DataFrame()
    except Exception as e:
        logging.exception("Unexpected error fetching CVEs: %s", e)
        return pd.DataFrame()

    if not fetched_cves:
        logging.info("No CVEs found matching NVD query criteria.")
        return pd.DataFrame()

    # --- Extract data (results in a list of lists of dictionaries) ---
    logging.info("Extracting data (exploding rows by CPE)...")
    all_extracted_rows = []
    for cve in fetched_cves:
        all_extracted_rows.extend(extract_cve_data(cve))

    if not all_extracted_rows:
        logging.warning("Extraction resulted in no data rows.")
        return pd.DataFrame()

    try:
        df = pd.DataFrame(all_extracted_rows)
        initial_count = len(df)
        logging.info(
            "Created initial DataFrame with %d rows (exploded by CPE).",
            initial_count,
        )

        # --- Apply Local Filters ---
        # 1. Convert Date Strings to Datetime for Filtering
        df['Published_DT'] = pd.to_datetime(df['Published_Date'], errors='coerce', utc=True)
        df['Modified_DT'] = pd.to_datetime(df['Modified_Date'], errors='coerce', utc=True)

        # 2. Define Date Filters based on Args
        now_utc = datetime.now(timezone.utc)
        date_filter_applied = False
        active_date_filters = df['Published_DT'].notna() # Start with rows that have a parseable date

        if args.published_last_days:
            start_filter = now_utc - timedelta(days=args.published_last_days)
            active_date_filters &= (df['Published_DT'] >= start_filter)
            logging.info(f"Applying local filter: Published in last {args.published_last_days} days.")
            date_filter_applied = True
        else:
            if args.pub_start_date:
                 start_filter = datetime.strptime(args.pub_start_date, '%Y-%m-%d').replace(tzinfo=timezone.utc)
                 active_date_filters &= (df['Published_DT'] >= start_filter)
                 logging.info(f"Applying local filter: Published on or after {args.pub_start_date}.")
                 date_filter_applied = True
            if args.pub_end_date:
                 end_filter = datetime.strptime(args.pub_end_date, '%Y-%m-%d').replace(hour=23,minute=59,second=59,microsecond=999999, tzinfo=timezone.utc)
                 active_date_filters &= (df['Published_DT'] <= end_filter)
                 logging.info(f"Applying local filter: Published on or before {args.pub_end_date}.")
                 date_filter_applied = True

        # Apply the combined date filter
        if date_filter_applied:
             df = df[active_date_filters]
             logging.info(f"{len(df)} rows remaining after date filtering.")
        else:
             logging.info("No date filters applied locally.")

        # 2b. Modified Date Filters
        mod_filter_applied = False
        active_mod_filters = df['Modified_DT'].notna()
        if args.modified_last_days:
            start_filter = now_utc - timedelta(days=args.modified_last_days)
            active_mod_filters &= (df['Modified_DT'] >= start_filter)
            logging.info(f"Applying local filter: Modified in last {args.modified_last_days} days.")
            mod_filter_applied = True
        else:
            if args.mod_start_date:
                 start_filter = datetime.strptime(args.mod_start_date, '%Y-%m-%d').replace(tzinfo=timezone.utc)
                 active_mod_filters &= (df['Modified_DT'] >= start_filter)
                 logging.info(f"Applying local filter: Modified on or after {args.mod_start_date}.")
                 mod_filter_applied = True
            if args.mod_end_date:
                 end_filter = datetime.strptime(args.mod_end_date, '%Y-%m-%d').replace(hour=23,minute=59,second=59,microsecond=999999, tzinfo=timezone.utc)
                 active_mod_filters &= (df['Modified_DT'] <= end_filter)
                 logging.info(f"Applying local filter: Modified on or before {args.mod_end_date}.")
                 mod_filter_applied = True

        if mod_filter_applied:
             df = df[active_mod_filters]
             logging.info(f"{len(df)} rows remaining after modified-date filtering.")
        else:
             logging.info("No modified-date filters applied locally.")


        # 3. Apply Local Severity Filter
        severities_to_keep = args.severity # Already validated and uppercased
        if 'ALL' not in severities_to_keep:
             logging.info(f"Applying local filter for severities: {severities_to_keep}")
             df = df[df['Severity'].fillna('').str.upper().isin(severities_to_keep)]
             logging.info(f"Filtered DataFrame by severity. Kept {len(df)} rows.")
        else:
            logging.info("Keeping ALL severities (after date filter) as requested.")


        # --- Finalize DataFrame ---
        if df.empty:
            logging.info("DataFrame is empty after all local filtering.")
            return pd.DataFrame()

        column_order = [
            "CVE_ID",
            "Published_Date",
            "Modified_Date",
            "Severity",
            "Score",
            "Score_Version",
            "Affected_CPE",
            "Vulnerable",
            "VersionStartIncluding",
            "VersionEndIncluding",
            "VersionStartExcluding",
            "VersionEndExcluding",
            "CPE_Parse_Status",
            "Description",
        ]
        df_final = df.drop(columns=["Published_DT", "Modified_DT"], errors="ignore")
        existing_columns = [col for col in column_order if col in df_final.columns]
        df_final = df_final[existing_columns].copy()

        sort_columns = ["CVE_ID", "Published_Date", "Affected_CPE"]
        sort_cols_exist = [col for col in sort_columns if col in df_final.columns]
        if sort_cols_exist:
            try:
                df_final.sort_values(by=sort_cols_exist, ascending=[True, False, True], na_position="last", inplace=True)
            except Exception as sort_e:
                logging.warning("Could not sort DataFrame: %s", sort_e)

        return df_final
    except Exception as e:
        logging.exception("Failed during DataFrame processing: %s", e)
        return pd.DataFrame()

def main():
    args = parse_arguments()
    all_frames = []

    if args.device_csv:
        try:
            devices_df = pd.read_csv(args.device_csv)
        except Exception as exc:
            logging.error("Failed to read device CSV: %s", exc)
            sys.exit(1)

        if 'Manufacturer' not in devices_df.columns or 'Platform' not in devices_df.columns:
            logging.error("Device CSV must contain 'Manufacturer' and 'Platform' columns.")
            sys.exit(1)

        for _, row in devices_df.iterrows():
            manufacturer = str(row.get('Manufacturer', '')).strip()
            platform = str(row.get('Platform', '')).strip()
            if not manufacturer or not platform:
                logging.warning("Skipping row with missing Manufacturer or Platform.")
                continue
            cpe_match = get_cpe_match_string(manufacturer, platform)
            if not cpe_match:
                continue
            version_start = row.get('VersionStart')
            version_end = row.get('VersionEnd')
            vs_type = row.get('VersionStartType', args.version_start_type)
            ve_type = row.get('VersionEndType', args.version_end_type)

            df_device = fetch_and_filter(args, cpe_match, version_start, vs_type, version_end, ve_type)
            if not df_device.empty:
                df_device.insert(0, 'Platform', platform)
                df_device.insert(0, 'Manufacturer', manufacturer)
                all_frames.append(df_device)
    else:
        df_device = fetch_and_filter(
            args,
            args.cpe_match,
            args.version_start,
            args.version_start_type,
            args.version_end,
            args.version_end_type,
        )
        if not df_device.empty:
            all_frames.append(df_device)

    if not all_frames:
        logging.info("No CVE data to save.")
        return

    final_df = pd.concat(all_frames, ignore_index=True)
    final_df.to_csv(args.output_csv, index=False, encoding='utf-8')
    logging.info(
        "Successfully saved %d filtered CVE/CPE rows to %s",
        len(final_df),
        args.output_csv,
    )


# --- Entry Point ---
if __name__ == "__main__":
    # No need for helper function defined inside main anymore
    main() # Call the main execution function


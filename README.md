# Device Compliance Audit

A small Python tool that audits a device inventory export (for example from Intune or Jamf) and reports devices that are out of compliance.

## What it checks
- MDM enrollment
- Disk encryption (FileVault / BitLocker)
- Minimum OS version (macOS 14+, Windows 11+)
- Stale devices (no check-in within a set number of days)

## Usage
```bash
python audit.py sample_data/devices.csv -o compliance_report.csv --stale-days 30
```

Input columns: `hostname, assigned_user, os, os_version, mdm_enrolled, disk_encrypted, last_check_in`

## Tests
```bash
pip install pytest
pytest
```

## Why I built it
Audit evidence requests (SOC 2, HITRUST) often ask for proof that every device is enrolled and encrypted. This script turns a manual spreadsheet review into a repeatable report.

Sample data is fictional.

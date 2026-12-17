#!/usr/bin/env python3
"""Device compliance audit.

Reads a device inventory export (CSV) from an MDM such as Intune or Jamf and
flags devices that are not enrolled, not encrypted, out of date, or stale.
Writes a CSV report and prints a summary. Uses only the Python standard library.
"""
import argparse
import csv
from datetime import date, datetime

MIN_OS = {"macOS": (14, 0), "Windows": (11, 0)}


def parse_version(text):
    """Return (major, minor) from strings like '14.6' or '11 23H2'."""
    parts = text.replace("H", ".").split()[0].split(".")
    major = int(parts[0])
    minor = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    return major, minor


def check_device(row, today, stale_days):
    issues = []
    if row["mdm_enrolled"].strip().lower() != "yes":
        issues.append("Not enrolled in MDM")
    if row["disk_encrypted"].strip().lower() != "yes":
        issues.append("Disk not encrypted")
    minimum = MIN_OS.get(row["os"])
    if minimum and parse_version(row["os_version"]) < minimum:
        issues.append(f"OS below minimum ({row['os']} {minimum[0]}+)")
    last_seen = datetime.strptime(row["last_check_in"], "%Y-%m-%d").date()
    age = (today - last_seen).days
    if age > stale_days:
        issues.append(f"Stale: no check-in for {age} days")
    return issues


def run(input_path, output_path, stale_days, today=None):
    today = today or date.today()
    with open(input_path, newline="") as f:
        rows = list(csv.DictReader(f))
    results = []
    for row in rows:
        issues = check_device(row, today, stale_days)
        results.append({
            "hostname": row["hostname"],
            "assigned_user": row["assigned_user"],
            "status": "NON-COMPLIANT" if issues else "COMPLIANT",
            "issues": "; ".join(issues),
        })
    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)
    bad = [r for r in results if r["status"] != "COMPLIANT"]
    print(f"Devices checked: {len(results)}")
    print(f"Non-compliant:   {len(bad)}")
    for r in bad:
        print(f"  - {r['hostname']} ({r['assigned_user']}): {r['issues']}")
    print(f"Report written to {output_path}")
    return results


def main():
    p = argparse.ArgumentParser(description="Audit a device inventory CSV.")
    p.add_argument("input", help="Path to device inventory CSV")
    p.add_argument("-o", "--output", default="compliance_report.csv")
    p.add_argument("--stale-days", type=int, default=30)
    args = p.parse_args()
    run(args.input, args.output, args.stale_days)


if __name__ == "__main__":
    main()

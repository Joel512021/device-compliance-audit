from datetime import date
from audit import check_device, parse_version

TODAY = date(2026, 12, 9)
GOOD = {"mdm_enrolled": "yes", "disk_encrypted": "yes", "os": "macOS",
        "os_version": "14.6", "last_check_in": "2026-12-08"}


def test_parse_version():
    assert parse_version("14.6") == (14, 6)
    assert parse_version("11 23H2") == (11, 0)


def test_compliant_device():
    assert check_device(GOOD, TODAY, 30) == []


def test_unenrolled_and_unencrypted():
    row = {**GOOD, "mdm_enrolled": "no", "disk_encrypted": "no"}
    assert len(check_device(row, TODAY, 30)) == 2


def test_stale_device():
    row = {**GOOD, "last_check_in": "2026-10-01"}
    assert any("Stale" in i for i in check_device(row, TODAY, 30))

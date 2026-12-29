"""StreamSight | Offline access review for Python 3.9+."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path

FIELDS = "user,system,role,enabled,employment,approval".split(",")
CONFLICTS = [("vendor_create", "payment_release"), ("developer", "deployer")]
PRIVILEGED = {"admin", "root", "dba"}


def review(data):
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
    if reader.fieldnames != FIELDS:
        raise ValueError("Expected header: " + ",".join(FIELDS))
    accounts, findings = {}, []

    def flag(rule, user, system, rows):
        findings.append(dict(rule=rule, user=user, system=system, records=rows))

    count = 0
    for count, row in enumerate(reader, 1):
        if None in row or any(v is None for v in row.values()):
            raise ValueError(f"Wrong column count at record {count}")
        user, system, role, enabled, employment, approval = (
            row[key].strip() for key in FIELDS
        )
        if not user or not system or not role or enabled not in {"yes", "no"} or employment not in {"active", "terminated"}:
            raise ValueError(f"Invalid identity, role or status at record {count}")
        if enabled == "no":
            continue
        roles = accounts.setdefault((user, system), {})
        roles.setdefault(role, []).append(count)
        if employment == "terminated":
            flag("TERMINATED_ENABLED", user, system, [count])
        if role in PRIVILEGED:
            flag("PRIVILEGED_REVIEW", user, system, [count])
        if not approval:
            flag("MISSING_APPROVAL_REFERENCE", user, system, [count])
    if not count:
        raise ValueError("Empty population")
    for (user, system), roles in accounts.items():
        for left, right in CONFLICTS:
            if left in roles and right in roles:
                flag("SOD_" + left.upper() + "_" + right.upper(), user, system,
                     sorted(roles[left] + roles[right]))
    return dict(sha256=hashlib.sha256(data).hexdigest(), records=count,
                finding_count=len(findings), findings=findings)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_file", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(review(args.csv_file.read_bytes()), indent=2))
    except (OSError, ValueError, csv.Error) as error:
        parser.error(str(error))

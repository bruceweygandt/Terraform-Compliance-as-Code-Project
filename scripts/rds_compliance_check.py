#!/usr/bin/env python3
"""Validate RDS encryption, network isolation, and backup protection."""

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any, Iterable


WORLD_CIDRS = {"0.0.0.0/0", "::/0"}


def run_aws(arguments: Iterable[str], profile: str | None = None) -> dict[str, Any]:
    command = ["aws", *arguments, "--output", "json"]
    if profile:
        command.extend(["--profile", profile])

    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "AWS CLI command failed")
    return json.loads(result.stdout)


def collect_live_evidence(profile: str | None = None) -> dict[str, Any]:
    rds = run_aws(["rds", "describe-db-instances"], profile)
    instances = rds.get("DBInstances", [])

    if len(instances) != 1:
        return {"instances": instances, "security_groups": []}

    instance = instances[0]
    group_ids = [
        group["VpcSecurityGroupId"]
        for group in instance.get("VpcSecurityGroups", [])
        if group.get("VpcSecurityGroupId")
    ]
    security_groups: list[dict[str, Any]] = []

    if group_ids:
        ec2 = run_aws(
            ["ec2", "describe-security-groups", "--group-ids", *group_ids],
            profile,
        )
        security_groups = ec2.get("SecurityGroups", [])

    return {"instances": [instance], "security_groups": security_groups}


def permission_is_world_open(permission: dict[str, Any]) -> bool:
    return any(
        item.get("CidrIp") in WORLD_CIDRS
        for item in permission.get("IpRanges", [])
    ) or any(
        item.get("CidrIpv6") in WORLD_CIDRS
        for item in permission.get("Ipv6Ranges", [])
    )


def evaluate(evidence: dict[str, Any]) -> dict[str, Any]:
    instances = evidence.get("instances", [])
    security_groups = evidence.get("security_groups", [])

    if len(instances) != 1:
        checks = {
            "exactly_one_rds_instance": False,
            "storage_encrypted": False,
            "publicly_accessible_disabled": False,
            "backup_retention_enabled": False,
            "mysql_ingress_restricted": False,
            "database_egress_disabled": False,
        }
        return {
            "control": "RDS-DATA-PROTECTION-AND-NETWORK-ISOLATION",
            "status": "FAIL",
            "checks": checks,
            "details": {"rds_instances_found": len(instances)},
            "evaluation_timestamp": datetime.now(timezone.utc).isoformat(),
        }

    instance = instances[0]
    backup_retention = int(instance.get("BackupRetentionPeriod", 0) or 0)

    ingress_restricted = False
    egress_disabled = False

    if len(security_groups) == 1:
        group = security_groups[0]
        ingress_permissions = group.get("IpPermissions", [])

        has_mysql_ingress = any(
            permission.get("FromPort") == 3306
            and permission.get("ToPort") == 3306
            and permission.get("IpProtocol") == "tcp"
            for permission in ingress_permissions
        )
        only_mysql_ingress = all(
            permission.get("FromPort") == 3306
            and permission.get("ToPort") == 3306
            and permission.get("IpProtocol") == "tcp"
            for permission in ingress_permissions
        )
        has_world_ingress = any(
            permission_is_world_open(permission)
            for permission in ingress_permissions
        )
        ingress_restricted = bool(ingress_permissions) and has_mysql_ingress and only_mysql_ingress and not has_world_ingress

        egress_disabled = len(group.get("IpPermissionsEgress", [])) == 0

    checks = {
        "exactly_one_rds_instance": True,
        "storage_encrypted": instance.get("StorageEncrypted") is True,
        "publicly_accessible_disabled": instance.get("PubliclyAccessible") is False,
        "backup_retention_enabled": backup_retention >= 1,
        "mysql_ingress_restricted": ingress_restricted,
        "database_egress_disabled": egress_disabled,
    }

    return {
        "control": "RDS-DATA-PROTECTION-AND-NETWORK-ISOLATION",
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "details": {
            "rds_identifier": instance.get("DBInstanceIdentifier"),
            "backup_retention_days": backup_retention,
        },
        "evaluation_timestamp": datetime.now(timezone.utc).isoformat(),
    }


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", help="AWS CLI profile name")
    parser.add_argument("--fixture", help="JSON evidence fixture instead of querying AWS")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    return parser


def main() -> int:
    args = parse_arguments().parse_args()

    try:
        if args.fixture:
            with open(args.fixture, "r", encoding="utf-8") as file:
                evidence = json.load(file)
        else:
            evidence = collect_live_evidence(args.profile)
    except (OSError, RuntimeError, json.JSONDecodeError) as error:
        print(f"Evidence collection failed: {error}", file=sys.stderr)
        return 2

    result = evaluate(evidence)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{result['status']} {result['control']}")
        for name, passed in result["checks"].items():
            print(f"{'PASS' if passed else 'FAIL'} {name}")

    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

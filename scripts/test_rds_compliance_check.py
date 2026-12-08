import copy
import importlib.util
import json
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("rds_compliance_check.py")
SPEC = importlib.util.spec_from_file_location("rds_compliance_check", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


COMPLIANT = {
    "instances": [{
        "DBInstanceIdentifier": "aca-capstone-mysql",
        "StorageEncrypted": True,
        "PubliclyAccessible": False,
        "BackupRetentionPeriod": 1,
    }],
    "security_groups": [{
        "IpPermissions": [{
            "IpProtocol": "tcp",
            "FromPort": 3306,
            "ToPort": 3306,
            "UserIdGroupPairs": [{"GroupId": "sg-app"}],
        }],
        "IpPermissionsEgress": [],
    }],
}


class RdsComplianceCheckTests(unittest.TestCase):
    def test_compliant_evidence_passes(self):
        self.assertEqual(MODULE.evaluate(COMPLIANT)["status"], "PASS")

    def test_public_database_fails(self):
        evidence = copy.deepcopy(COMPLIANT)
        evidence["instances"][0]["PubliclyAccessible"] = True
        self.assertEqual(MODULE.evaluate(evidence)["status"], "FAIL")

    def test_world_open_mysql_fails(self):
        evidence = copy.deepcopy(COMPLIANT)
        evidence["security_groups"][0]["IpPermissions"][0]["IpRanges"] = [
            {"CidrIp": "0.0.0.0/0"}
        ]
        self.assertEqual(MODULE.evaluate(evidence)["status"], "FAIL")

    def test_database_egress_fails(self):
        evidence = copy.deepcopy(COMPLIANT)
        evidence["security_groups"][0]["IpPermissionsEgress"] = [{
            "IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
        }]
        self.assertEqual(MODULE.evaluate(evidence)["status"], "FAIL")

    def test_compliant_fixture_passes(self):
        with open(SCRIPT.parent / "fixtures" / "rds_compliant.json", encoding="utf-8") as file:
            evidence = json.load(file)
        self.assertEqual(MODULE.evaluate(evidence)["status"], "PASS")

    def test_noncompliant_fixture_fails(self):
        with open(SCRIPT.parent / "fixtures" / "rds_noncompliant.json", encoding="utf-8") as file:
            evidence = json.load(file)
        self.assertEqual(MODULE.evaluate(evidence)["status"], "FAIL")

    def test_missing_instance_fails(self):
        self.assertEqual(MODULE.evaluate({"instances": [], "security_groups": []})["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()

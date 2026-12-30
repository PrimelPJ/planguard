import tempfile
import unittest
from datetime import date
from pathlib import Path

from planguard.scan import Config, ConfigError, Waiver, load_config, scan

from .helpers import make_plan

TODAY = date(2026, 10, 10)


def plan():
    return make_plan(
        ("aws_db_instance", "db", {"publicly_accessible": True, "storage_encrypted": True, "backup_retention_period": 0, "deletion_protection": True}),
        ("aws_ebs_volume", "v", {"encrypted": False}),
    )


def waiver(rule="PG006", resource="aws_db_instance.db", expires=date(2027, 1, 1)):
    return Waiver(rule, resource, "Demo database with fake data", expires, owner="primel")


class ScanTest(unittest.TestCase):
    def test_sorted_worst_first(self):
        result = scan(plan(), today=TODAY)
        self.assertEqual([f.rule.id for f in result.findings], ["PG006", "PG008", "PG011", "PG021"])

    def test_min_severity(self):
        result = scan(plan(), min_severity="high", today=TODAY)
        self.assertEqual([f.rule.id for f in result.findings], ["PG006"])

    def test_cloud_filter(self):
        result = scan(plan(), clouds={"azure"}, today=TODAY)
        self.assertEqual(result.findings, [])

    def test_skip_rules(self):
        result = scan(plan(), Config(skip_rules={"PG011"}), today=TODAY)
        self.assertNotIn("PG011", [f.rule.id for f in result.findings])


class WaiverTest(unittest.TestCase):
    def test_waiver_moves_finding_to_waived(self):
        result = scan(plan(), Config(waivers=[waiver()]), today=TODAY)
        self.assertEqual([f.rule.id for f in result.waived], ["PG006"])
        self.assertNotIn("PG006", [f.rule.id for f in result.active])

    def test_expired_waiver_does_not_apply(self):
        w = waiver(expires=date(2026, 1, 1))
        result = scan(plan(), Config(waivers=[w]), today=TODAY)
        self.assertIn("PG006", [f.rule.id for f in result.active])
        self.assertEqual(result.expired_waivers, [w])

    def test_waiver_on_its_last_day_still_works(self):
        result = scan(plan(), Config(waivers=[waiver(expires=TODAY)]), today=TODAY)
        self.assertEqual(len(result.waived), 1)

    def test_wildcards(self):
        result = scan(plan(), Config(waivers=[waiver(rule="PG0*", resource="*")]), today=TODAY)
        self.assertEqual(result.active, [])

    def test_waiver_matches_address_with_count_index(self):
        indexed = make_plan(("aws_ebs_volume", "v[0]", {"encrypted": False}))
        result = scan(indexed, Config(waivers=[waiver(rule="PG008", resource="aws_ebs_volume.v[0]")]), today=TODAY)
        self.assertEqual(result.active, [])
        self.assertEqual(len(result.waived), 1)

    def test_waiver_matches_address_with_for_each_key(self):
        keyed = make_plan(("aws_ebs_volume", 'v["a"]', {"encrypted": False}))
        result = scan(keyed, Config(waivers=[waiver(rule="PG008", resource='aws_ebs_volume.v["a"]')]), today=TODAY)
        self.assertEqual(result.active, [])

    def test_indexed_waiver_does_not_match_other_index(self):
        indexed = make_plan(("aws_ebs_volume", "v[1]", {"encrypted": False}))
        result = scan(indexed, Config(waivers=[waiver(rule="PG008", resource="aws_ebs_volume.v[0]")]), today=TODAY)
        self.assertEqual(len(result.active), 1)

    def test_wildcard_still_works_with_index(self):
        indexed = make_plan(("aws_ebs_volume", "v[0]", {"encrypted": False}))
        result = scan(indexed, Config(waivers=[waiver(rule="PG008", resource="aws_ebs_volume.*")]), today=TODAY)
        self.assertEqual(result.active, [])

    def test_unused_waiver_is_reported(self):
        w = waiver(resource="aws_db_instance.other")
        result = scan(plan(), Config(waivers=[w]), today=TODAY)
        self.assertEqual(result.unused_waivers, [w])


class LoadConfigTest(unittest.TestCase):
    def write(self, text):
        self.dir = tempfile.TemporaryDirectory()
        path = Path(self.dir.name) / "planguard.toml"
        path.write_text(text)
        return path

    def tearDown(self):
        if hasattr(self, "dir"):
            self.dir.cleanup()

    def test_good_config(self):
        cfg = load_config(self.write('skip_rules = ["PG012"]\n[[waiver]]\nrule = "PG003"\nresource = "x"\nreason = "ok"\nexpires = 2027-01-01\n'))
        self.assertEqual(cfg.skip_rules, {"PG012"})
        self.assertEqual(cfg.waivers[0].expires, date(2027, 1, 1))

    def test_expires_as_datetime_becomes_a_date(self):
        cfg = load_config(self.write('[[waiver]]\nrule = "PG006"\nresource = "aws_db_instance.db"\nreason = "ok"\nexpires = 2027-01-01T00:00:00Z\n'))
        self.assertEqual(cfg.waivers[0].expires, date(2027, 1, 1))
        self.assertIs(type(cfg.waivers[0].expires), date)
        result = scan(plan(), cfg, today=TODAY)
        self.assertEqual(len(result.waived), 1)

    def test_date_as_string(self):
        cfg = load_config(self.write('[[waiver]]\nrule = "PG003"\nresource = "x"\nreason = "ok"\nexpires = "2027-01-01"\n'))
        self.assertEqual(cfg.waivers[0].expires, date(2027, 1, 1))

    def test_waiver_needs_a_reason(self):
        with self.assertRaisesRegex(ConfigError, "missing 'reason'"):
            load_config(self.write('[[waiver]]\nrule = "PG003"\nresource = "x"\nexpires = 2027-01-01\n'))

    def test_waiver_needs_an_end_date(self):
        with self.assertRaisesRegex(ConfigError, "missing 'expires'"):
            load_config(self.write('[[waiver]]\nrule = "PG003"\nresource = "x"\nreason = "ok"\n'))

    def test_bad_date(self):
        with self.assertRaisesRegex(ConfigError, "must be a date"):
            load_config(self.write('[[waiver]]\nrule = "PG003"\nresource = "x"\nreason = "ok"\nexpires = "soon"\n'))

    def test_unknown_rule_in_skip_list(self):
        with self.assertRaisesRegex(ConfigError, "PG999"):
            load_config(self.write('skip_rules = ["PG999"]\n'))

    def test_waiver_table_instead_of_array_is_a_config_error(self):
        with self.assertRaisesRegex(ConfigError, r"\[\[waiver\]\]"):
            load_config(self.write('[waiver]\nrule = "PG003"\n'))

    def test_skip_rules_must_be_a_list(self):
        with self.assertRaisesRegex(ConfigError, "skip_rules must be a list"):
            load_config(self.write('skip_rules = "PG012"\n'))

    def test_waiver_fields_must_be_text(self):
        for field in ("rule", "resource", "reason"):
            values = {"rule": '"PG003"', "resource": '"x"', "reason": '"ok"'}
            values[field] = "5"
            body = "[[waiver]]\n" + "".join(f"{k} = {v}\n" for k, v in values.items()) + "expires = 2027-01-01\n"
            with self.subTest(field=field), self.assertRaisesRegex(ConfigError, f"'{field}' must be text"):
                load_config(self.write(body))

    def test_waiver_rule_list_is_a_config_error(self):
        with self.assertRaisesRegex(ConfigError, "'rule' must be text"):
            load_config(self.write('[[waiver]]\nrule = ["PG003"]\nresource = "x"\nreason = "ok"\nexpires = 2027-01-01\n'))

    def test_broken_toml(self):
        with self.assertRaises(ConfigError):
            load_config(self.write("skip_rules = [\n"))


if __name__ == "__main__":
    unittest.main()

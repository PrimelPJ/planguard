import json
import unittest

from .helpers import hits, make_plan

BLOCK_ALL = {"block_public_acls": True, "block_public_policy": True, "ignore_public_acls": True, "restrict_public_buckets": True}
LINK = {"bucket": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]}


def sg(*rules):
    return make_plan(("aws_security_group", "sg", {"ingress": list(rules)}))


def ingress(port_from, port_to, cidr="0.0.0.0/0", protocol="tcp"):
    return {"protocol": protocol, "from_port": port_from, "to_port": port_to, "cidr_blocks": [cidr], "ipv6_cidr_blocks": []}


class S3Test(unittest.TestCase):
    def test_public_acl(self):
        self.assertEqual(hits(make_plan(("aws_s3_bucket_acl", "b", {"acl": "public-read"})), "PG001"), ["aws_s3_bucket_acl.b"])
        self.assertEqual(hits(make_plan(("aws_s3_bucket_acl", "b", {"acl": "private"})), "PG001"), [])

    def test_bucket_without_access_block(self):
        self.assertEqual(hits(make_plan(("aws_s3_bucket", "b", {})), "PG002"), ["aws_s3_bucket.b"])

    def test_access_block_with_a_setting_off(self):
        plan = make_plan(
            ("aws_s3_bucket", "b", {}),
            ("aws_s3_bucket_public_access_block", "b", {**BLOCK_ALL, "restrict_public_buckets": False}),
            refs={"aws_s3_bucket_public_access_block.b": LINK},
        )
        self.assertEqual(hits(plan, "PG002"), ["aws_s3_bucket_public_access_block.b"])

    def test_full_access_block_passes(self):
        plan = make_plan(
            ("aws_s3_bucket", "b", {}),
            ("aws_s3_bucket_public_access_block", "b", BLOCK_ALL),
            refs={"aws_s3_bucket_public_access_block.b": LINK},
        )
        self.assertEqual(hits(plan, "PG002"), [])

    def test_account_wide_block_covers_all_buckets(self):
        plan = make_plan(("aws_s3_bucket", "b", {}), ("aws_s3_account_public_access_block", "acct", BLOCK_ALL))
        self.assertEqual(hits(plan, "PG002"), [])

    def test_versioning(self):
        self.assertEqual(hits(make_plan(("aws_s3_bucket", "b", {})), "PG003"), ["aws_s3_bucket.b"])
        on = make_plan(
            ("aws_s3_bucket", "b", {}),
            ("aws_s3_bucket_versioning", "b", {"versioning_configuration": [{"status": "Enabled"}]}),
            refs={"aws_s3_bucket_versioning.b": LINK},
        )
        self.assertEqual(hits(on, "PG003"), [])

    def test_old_inline_versioning(self):
        plan = make_plan(("aws_s3_bucket", "b", {"versioning": [{"enabled": True}]}))
        self.assertEqual(hits(plan, "PG003"), [])


class SecurityGroupTest(unittest.TestCase):
    def test_ssh_open_to_internet(self):
        self.assertEqual(hits(sg(ingress(22, 22)), "PG004"), ["aws_security_group.sg"])

    def test_rdp_inside_a_range(self):
        self.assertEqual(hits(sg(ingress(3000, 4000)), "PG004"), ["aws_security_group.sg"])

    def test_ssh_from_private_range_is_fine(self):
        self.assertEqual(hits(sg(ingress(22, 22, cidr="10.0.0.0/8")), "PG004"), [])

    def test_https_is_fine(self):
        self.assertEqual(hits(sg(ingress(443, 443)), "PG004"), [])
        self.assertEqual(hits(sg(ingress(443, 443)), "PG005"), [])

    def test_ipv6_internet(self):
        rule = {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": [], "ipv6_cidr_blocks": ["::/0"]}
        self.assertEqual(hits(sg(rule), "PG004"), ["aws_security_group.sg"])

    def test_all_traffic_is_pg005_not_pg004(self):
        plan = sg(ingress(0, 0, protocol="-1"))
        self.assertEqual(hits(plan, "PG005"), ["aws_security_group.sg"])
        self.assertEqual(hits(plan, "PG004"), [])

    def test_standalone_rule_resources(self):
        plan = make_plan(
            ("aws_security_group_rule", "r", {"type": "ingress", "protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}),
            ("aws_vpc_security_group_ingress_rule", "v", {"ip_protocol": "-1", "cidr_ipv4": "0.0.0.0/0"}),
        )
        self.assertEqual(hits(plan, "PG004"), ["aws_security_group_rule.r"])
        self.assertEqual(hits(plan, "PG005"), ["aws_vpc_security_group_ingress_rule.v"])

    def test_egress_rules_are_ignored(self):
        plan = make_plan(("aws_security_group_rule", "r", {"type": "egress", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]}))
        self.assertEqual(hits(plan, "PG005"), [])


class DatabaseAndComputeTest(unittest.TestCase):
    def test_rds(self):
        bad = make_plan(("aws_db_instance", "db", {"publicly_accessible": True, "storage_encrypted": False, "backup_retention_period": 0}))
        good = make_plan(("aws_db_instance", "db", {"publicly_accessible": False, "storage_encrypted": True, "backup_retention_period": 7}))
        for rule in ("PG006", "PG007", "PG011"):
            self.assertEqual(hits(bad, rule), ["aws_db_instance.db"], rule)
            self.assertEqual(hits(good, rule), [], rule)

    def test_public_rds_cluster_instance(self):
        bad = make_plan(("aws_rds_cluster_instance", "writer", {"publicly_accessible": True}))
        good = make_plan(("aws_rds_cluster_instance", "writer", {"publicly_accessible": False}))
        self.assertEqual(hits(bad, "PG006"), ["aws_rds_cluster_instance.writer"])
        self.assertEqual(hits(good, "PG006"), [])

    def test_unknown_values_are_not_flagged(self):
        # Values Terraform only knows after apply are missing from the plan.
        self.assertEqual(hits(make_plan(("aws_db_instance", "db", {})), "PG007"), [])

    def test_ebs(self):
        self.assertEqual(hits(make_plan(("aws_ebs_volume", "v", {"encrypted": False})), "PG008"), ["aws_ebs_volume.v"])
        self.assertEqual(hits(make_plan(("aws_ebs_volume", "v", {"encrypted": True})), "PG008"), [])

    def test_ebs_block_device_on_instance(self):
        def vm(*disks):
            return make_plan(("aws_instance", "i", {"ebs_block_device": list(disks)}))

        self.assertEqual(hits(vm({"device_name": "/dev/sdb", "encrypted": False}), "PG008"), ["aws_instance.i"])
        # The second disk is the unencrypted one.
        self.assertEqual(
            hits(vm({"device_name": "/dev/sdb", "encrypted": True}, {"device_name": "/dev/sdc", "encrypted": False}), "PG008"),
            ["aws_instance.i"],
        )
        self.assertEqual(hits(vm({"device_name": "/dev/sdb", "encrypted": True}), "PG008"), [])
        # Not known until apply: left out of the plan, so nothing to judge.
        self.assertEqual(hits(vm({"device_name": "/dev/sdb"}), "PG008"), [])

    def test_imdsv2(self):
        bad = make_plan(("aws_instance", "i", {"metadata_options": [{"http_tokens": "optional"}]}))
        none = make_plan(("aws_instance", "i", {"metadata_options": []}))
        good = make_plan(("aws_instance", "i", {"metadata_options": [{"http_tokens": "required"}]}))
        self.assertEqual(hits(bad, "PG012"), ["aws_instance.i"])
        self.assertEqual(hits(none, "PG012"), ["aws_instance.i"])
        self.assertEqual(hits(good, "PG012"), [])

    def test_cloudtrail(self):
        bad = make_plan(("aws_cloudtrail", "t", {"is_multi_region_trail": False, "enable_log_file_validation": True}))
        good = make_plan(("aws_cloudtrail", "t", {"is_multi_region_trail": True, "enable_log_file_validation": True}))
        self.assertEqual(hits(bad, "PG010"), ["aws_cloudtrail.t"])
        self.assertEqual(hits(good, "PG010"), [])


class IamTest(unittest.TestCase):
    def policy(self, statement):
        return make_plan(("aws_iam_policy", "p", {"policy": json.dumps({"Statement": statement})}))

    def test_admin_policy(self):
        self.assertEqual(hits(self.policy([{"Effect": "Allow", "Action": "*", "Resource": "*"}]), "PG009"), ["aws_iam_policy.p"])

    def test_star_inside_a_list(self):
        st = {"Effect": "Allow", "Action": ["s3:GetObject", "*"], "Resource": ["*"]}
        self.assertEqual(hits(self.policy([st]), "PG009"), ["aws_iam_policy.p"])

    def test_single_statement_object(self):
        self.assertEqual(hits(self.policy({"Effect": "Allow", "Action": "*", "Resource": "*"}), "PG009"), ["aws_iam_policy.p"])

    def test_deny_star_is_fine(self):
        self.assertEqual(hits(self.policy([{"Effect": "Deny", "Action": "*", "Resource": "*"}]), "PG009"), [])

    def test_scoped_policy_is_fine(self):
        st = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}
        self.assertEqual(hits(self.policy([st]), "PG009"), [])

    def test_unknown_policy_is_skipped(self):
        self.assertEqual(hits(make_plan(("aws_iam_policy", "p", {})), "PG009"), [])

    ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"

    def test_admin_managed_policy_attachment(self):
        for kind in (
            "aws_iam_role_policy_attachment",
            "aws_iam_user_policy_attachment",
            "aws_iam_group_policy_attachment",
            "aws_iam_policy_attachment",
        ):
            plan = make_plan((kind, "a", {"policy_arn": self.ADMIN}))
            self.assertEqual(hits(plan, "PG009"), [f"{kind}.a"], kind)

    def test_admin_in_other_partition(self):
        arn = "arn:aws-us-gov:iam::aws:policy/AdministratorAccess"
        plan = make_plan(("aws_iam_role_policy_attachment", "a", {"policy_arn": arn}))
        self.assertEqual(hits(plan, "PG009"), ["aws_iam_role_policy_attachment.a"])

    def test_admin_in_role_managed_policy_arns(self):
        plan = make_plan(("aws_iam_role", "r", {"managed_policy_arns": ["arn:aws:iam::aws:policy/ReadOnlyAccess", self.ADMIN]}))
        self.assertEqual(hits(plan, "PG009"), ["aws_iam_role.r"])

    def test_admin_in_role_inline_policy(self):
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
        plan = make_plan(("aws_iam_role", "r", {"inline_policy": [{"name": "x", "policy": doc}]}))
        self.assertEqual(hits(plan, "PG009"), ["aws_iam_role.r"])

    def test_scoped_role_inline_policy_is_fine(self):
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]})
        plan = make_plan(("aws_iam_role", "r", {"inline_policy": [{"name": "x", "policy": doc}]}))
        self.assertEqual(hits(plan, "PG009"), [])

    def test_other_managed_policies_are_fine(self):
        for arn in (
            "arn:aws:iam::aws:policy/ReadOnlyAccess",
            "arn:aws:iam::aws:policy/AdministratorAccess-Amplify",
            "arn:aws:iam::123456789012:policy/AdministratorAccess",
        ):
            plan = make_plan(("aws_iam_role_policy_attachment", "a", {"policy_arn": arn}))
            self.assertEqual(hits(plan, "PG009"), [], arn)
        self.assertEqual(hits(make_plan(("aws_iam_role", "r", {"managed_policy_arns": []})), "PG009"), [])
        self.assertEqual(hits(make_plan(("aws_iam_role", "r", {})), "PG009"), [])
        self.assertEqual(hits(make_plan(("aws_iam_role_policy_attachment", "a", {})), "PG009"), [])


if __name__ == "__main__":
    unittest.main()


class MoreAwsRulesTest(unittest.TestCase):
    def test_sqs_kms_key(self):
        def q(values):
            return hits(make_plan(("aws_sqs_queue", "q", values)), "PG020")

        self.assertEqual(q({"kms_master_key_id": None}), ["aws_sqs_queue.q"])
        self.assertEqual(q({"kms_master_key_id": ""}), ["aws_sqs_queue.q"])
        self.assertEqual(q({"kms_master_key_id": "alias/queue"}), [])

    def test_sqs_kms_key_unknown_until_apply(self):
        # the key is created in the same plan, so Terraform leaves the value out
        self.assertEqual(hits(make_plan(("aws_sqs_queue", "q", {"name": "q"})), "PG020"), [])

    def test_kms_key_rotation(self):
        self.assertEqual(hits(make_plan(("aws_kms_key", "k", {"enable_key_rotation": False})), "PG013"), ["aws_kms_key.k"])
        self.assertEqual(hits(make_plan(("aws_kms_key", "k", {"enable_key_rotation": True})), "PG013"), [])

    def test_kms_key_rotation_skips_keys_that_cannot_rotate(self):
        # AWS only rotates symmetric encryption keys, so these cannot be fixed.
        rsa = {"key_usage": "SIGN_VERIFY", "customer_master_key_spec": "RSA_2048", "enable_key_rotation": False}
        hmac = {"key_usage": "GENERATE_VERIFY_MAC", "customer_master_key_spec": "HMAC_256", "enable_key_rotation": False}
        self.assertEqual(hits(make_plan(("aws_kms_key", "sign", rsa)), "PG013"), [])
        self.assertEqual(hits(make_plan(("aws_kms_key", "mac", hmac)), "PG013"), [])

    def test_kms_key_rotation_still_flags_explicit_symmetric_key(self):
        sym = {"key_usage": "ENCRYPT_DECRYPT", "customer_master_key_spec": "SYMMETRIC_DEFAULT", "enable_key_rotation": False}
        self.assertEqual(hits(make_plan(("aws_kms_key", "k", sym)), "PG013"), ["aws_kms_key.k"])

    def test_ecr_scan_on_push(self):
        off = {"image_scanning_configuration": [{"scan_on_push": False}]}
        on = {"image_scanning_configuration": [{"scan_on_push": True}]}
        self.assertEqual(hits(make_plan(("aws_ecr_repository", "r", off)), "PG014"), ["aws_ecr_repository.r"])
        self.assertEqual(hits(make_plan(("aws_ecr_repository", "r", on)), "PG014"), [])

    def test_lambda_url_auth(self):
        self.assertEqual(hits(make_plan(("aws_lambda_function_url", "u", {"authorization_type": "NONE"})), "PG015"), ["aws_lambda_function_url.u"])
        self.assertEqual(hits(make_plan(("aws_lambda_function_url", "u", {"authorization_type": "AWS_IAM"})), "PG015"), [])

    def test_rds_deletion_protection_and_retention(self):
        weak = make_plan(("aws_db_instance", "d", {"deletion_protection": False, "backup_retention_period": 1}))
        self.assertEqual(hits(weak, "PG018"), ["aws_db_instance.d"])
        self.assertEqual(hits(weak, "PG021"), ["aws_db_instance.d"])
        strong = make_plan(("aws_db_instance", "d", {"deletion_protection": True, "backup_retention_period": 7}))
        self.assertEqual(hits(strong, "PG018"), [])
        self.assertEqual(hits(strong, "PG021"), [])

    def test_rds_deletion_protection_unknown_until_apply(self):
        # the value comes from a module output, so Terraform leaves it out of the plan
        plan = make_plan(
            ("aws_db_instance", "d", {"backup_retention_period": 7}),
            refs={"aws_db_instance.d": {"deletion_protection": ["module.flags.protect"]}},
        )
        self.assertEqual(hits(plan, "PG018"), [])

    def test_rds_backup_retention_unknown_until_apply(self):
        plan = make_plan(
            ("aws_db_instance", "d", {"deletion_protection": True}),
            refs={"aws_db_instance.d": {"backup_retention_period": ["module.flags.days"]}},
        )
        self.assertEqual(hits(plan, "PG021"), [])

    def test_rds_backup_retention_never_set_is_still_flagged(self):
        plan = make_plan(("aws_db_instance", "d", {"deletion_protection": True}))
        self.assertEqual(hits(plan, "PG021"), ["aws_db_instance.d"])

    def test_ecs_log_configuration(self):
        def task(containers):
            return make_plan(("aws_ecs_task_definition", "t", {"container_definitions": json.dumps(containers)}))

        self.assertEqual(hits(task([{"name": "web"}]), "PG019"), ["aws_ecs_task_definition.t"])
        self.assertEqual(hits(task([{"name": "web", "logConfiguration": {"logDriver": "awslogs"}}]), "PG019"), [])


class S3LoggingAndLifecycleTest(unittest.TestCase):
    OTHER = {"bucket": ["aws_s3_bucket.other.id", "aws_s3_bucket.other"]}

    def test_logging_missing_is_flagged(self):
        self.assertEqual(hits(make_plan(("aws_s3_bucket", "b", {})), "PG016"), ["aws_s3_bucket.b"])

    def test_logging_inline_block_passes(self):
        plan = make_plan(("aws_s3_bucket", "b", {"logging": [{"target_bucket": "logs"}]}))
        self.assertEqual(hits(plan, "PG016"), [])

    def test_logging_resource_linked_to_bucket_passes(self):
        plan = make_plan(
            ("aws_s3_bucket", "b", {}),
            ("aws_s3_bucket_logging", "b", {"target_bucket": "logs"}),
            refs={"aws_s3_bucket_logging.b": LINK},
        )
        self.assertEqual(hits(plan, "PG016"), [])

    def test_logging_resource_for_other_bucket_does_not_count(self):
        plan = make_plan(
            ("aws_s3_bucket", "b", {}),
            ("aws_s3_bucket", "other", {}),
            ("aws_s3_bucket_logging", "o", {"target_bucket": "logs"}),
            refs={"aws_s3_bucket_logging.o": self.OTHER},
        )
        self.assertEqual(hits(plan, "PG016"), ["aws_s3_bucket.b"])

    def test_lifecycle_missing_is_flagged(self):
        self.assertEqual(hits(make_plan(("aws_s3_bucket", "b", {})), "PG017"), ["aws_s3_bucket.b"])

    def test_lifecycle_resource_linked_to_bucket_passes(self):
        plan = make_plan(
            ("aws_s3_bucket", "b", {}),
            ("aws_s3_bucket_lifecycle_configuration", "b", {}),
            refs={"aws_s3_bucket_lifecycle_configuration.b": LINK},
        )
        self.assertEqual(hits(plan, "PG017"), [])

    def test_lifecycle_resource_for_other_bucket_does_not_count(self):
        plan = make_plan(
            ("aws_s3_bucket", "b", {}),
            ("aws_s3_bucket", "other", {}),
            ("aws_s3_bucket_lifecycle_configuration", "o", {}),
            refs={"aws_s3_bucket_lifecycle_configuration.o": self.OTHER},
        )
        self.assertEqual(hits(plan, "PG017"), ["aws_s3_bucket.b"])

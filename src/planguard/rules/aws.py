"""Checks for AWS resources."""

from __future__ import annotations

import json
import re
from typing import Iterator

from ..plan import Plan, Resource
from .base import Hit, admin_ports_in, is_internet, rule

# ---------- S3 ----------

PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}
BLOCK_SETTINGS = ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]


@rule(
    "PG001",
    "S3 bucket has a public ACL",
    "high",
    "aws",
    ["AC-3", "SC-7"],
    risk="Anyone on the internet (or any AWS user) can read the files in this bucket.",
    fix="Set the ACL to private and share files with signed URLs or a bucket policy that names who can read.",
)
def s3_public_acl(plan: Plan) -> Iterator[Hit]:
    for res in plan.of_type("aws_s3_bucket", "aws_s3_bucket_acl"):
        acl = res.get("acl")
        if acl in PUBLIC_ACLS:
            yield res, f"ACL is '{acl}', which opens the bucket to the public"


@rule(
    "PG002",
    "S3 bucket is not protected by a public access block",
    "high",
    "aws",
    ["AC-3", "SC-7"],
    risk="Without a public access block, one wrong ACL or policy can make the bucket public.",
    fix="Add an aws_s3_bucket_public_access_block for the bucket with all four settings set to true.",
)
def s3_public_access_block(plan: Plan) -> Iterator[Hit]:
    # An account-wide block with every setting on protects all buckets.
    for account in plan.of_type("aws_s3_account_public_access_block"):
        if all(account.get(s) is True for s in BLOCK_SETTINGS):
            return

    blocks = plan.of_type("aws_s3_bucket_public_access_block")
    for bucket in plan.of_type("aws_s3_bucket"):
        mine = [b for b in blocks if b.points_to("bucket", bucket)]
        if not mine:
            yield bucket, "no public access block is attached to this bucket"
            continue
        off = [s for s in BLOCK_SETTINGS if mine[0].known(s) and mine[0].get(s) is not True]
        if off:
            yield mine[0], f"public access block has these turned off: {', '.join(off)}"


@rule(
    "PG003",
    "S3 bucket does not keep old versions",
    "medium",
    "aws",
    ["CP-9"],
    risk="If a file is deleted or overwritten (by mistake or by ransomware), it cannot be brought back.",
    fix='Add aws_s3_bucket_versioning for the bucket with status = "Enabled".',
)
def s3_versioning(plan: Plan) -> Iterator[Hit]:
    versioning = plan.of_type("aws_s3_bucket_versioning")
    for bucket in plan.of_type("aws_s3_bucket"):
        if bucket.block("versioning").get("enabled") is True:
            continue  # old inline style
        mine = [v for v in versioning if v.points_to("bucket", bucket)]
        if not mine:
            yield bucket, "versioning is not set up for this bucket"
            continue
        status = mine[0].block("versioning_configuration").get("status")
        if status != "Enabled":
            yield mine[0], f"versioning status is '{status}', not 'Enabled'"


# ---------- Security groups ----------


def _ingress(plan: Plan) -> Iterator[tuple[Resource, str, int, int, list[str]]]:
    """Every inbound rule as (resource, protocol, from_port, to_port, sources)."""
    for sg in plan.of_type("aws_security_group"):
        for r in sg.get("ingress", []):
            sources = list(r.get("cidr_blocks") or []) + list(r.get("ipv6_cidr_blocks") or [])
            yield sg, str(r.get("protocol")), int(r.get("from_port") or 0), int(r.get("to_port") or 0), sources
    for r in plan.of_type("aws_security_group_rule"):
        if r.get("type") == "ingress":
            sources = list(r.get("cidr_blocks", [])) + list(r.get("ipv6_cidr_blocks", []))
            yield r, str(r.get("protocol")), int(r.get("from_port") or 0), int(r.get("to_port") or 0), sources
    for r in plan.of_type("aws_vpc_security_group_ingress_rule"):
        sources = [c for c in (r.get("cidr_ipv4"), r.get("cidr_ipv6")) if c]
        yield r, str(r.get("ip_protocol")), int(r.get("from_port") or 0), int(r.get("to_port") or 0), sources


def _all_traffic(protocol: str, low: int, high: int) -> bool:
    return protocol.lower() in ("-1", "all") or (low <= 0 and high >= 65535)


@rule(
    "PG004",
    "SSH or RDP is open to the whole internet",
    "critical",
    "aws",
    ["SC-7", "AC-17"],
    risk="Bots scan the internet for open SSH and RDP all day and try to guess passwords or use known bugs.",
    fix="Only allow your own IP range, or close the port and use AWS Systems Manager Session Manager.",
)
def sg_admin_ports(plan: Plan) -> Iterator[Hit]:
    for res, protocol, low, high, sources in _ingress(plan):
        if _all_traffic(protocol, low, high) or protocol.lower() not in ("tcp", "6"):
            continue  # all-traffic rules are reported by PG005
        open_to = [s for s in sources if is_internet(s)]
        ports = admin_ports_in(low, high)
        if open_to and ports:
            yield res, f"{' and '.join(ports)} is open to {', '.join(open_to)}"


@rule(
    "PG005",
    "Every port is open to the whole internet",
    "high",
    "aws",
    ["SC-7"],
    risk="Every service on the server can be reached by anyone, including ones you forgot were running.",
    fix="Only open the ports you need (like 443), and only to the sources that need them.",
)
def sg_all_ports(plan: Plan) -> Iterator[Hit]:
    for res, protocol, low, high, sources in _ingress(plan):
        open_to = [s for s in sources if is_internet(s)]
        if open_to and _all_traffic(protocol, low, high):
            yield res, f"all inbound traffic is allowed from {', '.join(open_to)}"


# ---------- Databases ----------


@rule(
    "PG006",
    "Database can be reached from the internet",
    "high",
    "aws",
    ["SC-7", "AC-3"],
    risk="The database gets a public address, so attackers can try to log in to it directly.",
    fix="Set publicly_accessible = false and reach the database from inside the VPC.",
)
def rds_public(plan: Plan) -> Iterator[Hit]:
    for db in plan.of_type("aws_db_instance", "aws_rds_cluster_instance"):
        if db.get("publicly_accessible") is True:
            yield db, "publicly_accessible is true"


@rule(
    "PG007",
    "Database storage is not encrypted",
    "high",
    "aws",
    ["SC-28"],
    risk="Anyone who gets a copy of the disk or a snapshot can read the data.",
    fix="Set storage_encrypted = true (this can only be set when the database is created).",
)
def rds_encryption(plan: Plan) -> Iterator[Hit]:
    for db in plan.of_type("aws_db_instance", "aws_rds_cluster"):
        if db.known("storage_encrypted") and db.get("storage_encrypted") is not True:
            yield db, "storage_encrypted is not true"


@rule(
    "PG008",
    "Disk is not encrypted",
    "medium",
    "aws",
    ["SC-28"],
    risk="Anyone who gets a copy of the disk or a snapshot can read the data on it.",
    fix="Set encrypted = true on the volume, or turn on EBS encryption by default for the account.",
)
def ebs_encryption(plan: Plan) -> Iterator[Hit]:
    for vol in plan.of_type("aws_ebs_volume"):
        if vol.known("encrypted") and vol.get("encrypted") is not True:
            yield vol, "volume is not encrypted"
    for vm in plan.of_type("aws_instance"):
        root = vm.block("root_block_device")
        if "encrypted" in root and root["encrypted"] is not True:
            yield vm, "root disk is not encrypted"
        for disk in vm.get("ebs_block_device", []):
            if isinstance(disk, dict) and "encrypted" in disk and disk["encrypted"] is not True:
                yield vm, f"data disk {disk.get('device_name', '<unnamed>')} is not encrypted"


@rule(
    "PG009",
    "IAM policy gives full admin access",
    "critical",
    "aws",
    ["AC-6"],
    risk="Whoever gets this policy can do anything in the account, including deleting everything.",
    fix="List only the actions and resources the role really needs.",
)
def iam_admin(plan: Plan) -> Iterator[Hit]:
    types = ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy")
    for pol in plan.of_type(*types):
        if _allows_everything(pol.get("policy", "")):
            yield pol, 'allows Action "*" on Resource "*"'

    for res in plan.of_type(*ADMIN_ATTACHMENT_TYPES):
        if _is_admin_arn(res.get("policy_arn")):
            yield res, "attaches the AWS managed AdministratorAccess policy"
    for role in plan.of_type("aws_iam_role"):
        if any(_is_admin_arn(arn) for arn in role.get("managed_policy_arns", [])):
            yield role, "attaches the AWS managed AdministratorAccess policy"
        for inline in role.get("inline_policy", []):
            if isinstance(inline, dict) and _allows_everything(inline.get("policy", "")):
                yield role, 'has an inline policy that allows Action "*" on Resource "*"'
                break


ADMIN_ATTACHMENT_TYPES = (
    "aws_iam_role_policy_attachment",
    "aws_iam_user_policy_attachment",
    "aws_iam_group_policy_attachment",
    "aws_iam_policy_attachment",
)
_ADMIN_ARN = re.compile(r"arn:aws[a-z-]*:iam::aws:policy/AdministratorAccess")


def _is_admin_arn(value: object) -> bool:
    return isinstance(value, str) and _ADMIN_ARN.fullmatch(value) is not None


def _allows_everything(policy_json: object) -> bool:
    """True if a policy document has an Allow statement for Action "*" on Resource "*"."""
    try:
        doc = json.loads(policy_json)
    except (TypeError, ValueError):
        return False  # not known yet, or not JSON
    statements = doc.get("Statement", []) if isinstance(doc, dict) else []
    if isinstance(statements, dict):
        statements = [statements]
    return any(
        isinstance(st, dict) and st.get("Effect") == "Allow" and _has_star(st.get("Action")) and _has_star(st.get("Resource"))
        for st in statements
    )


def _has_star(value: object) -> bool:
    if isinstance(value, str):
        return value == "*"
    return isinstance(value, list) and "*" in value


@rule(
    "PG010",
    "CloudTrail is missing key settings",
    "medium",
    "aws",
    ["AU-2", "AU-9", "AU-12"],
    risk="Activity in some regions is not logged, or someone could edit the logs without you knowing.",
    fix="Set is_multi_region_trail = true and enable_log_file_validation = true.",
)
def cloudtrail(plan: Plan) -> Iterator[Hit]:
    for trail in plan.of_type("aws_cloudtrail"):
        missing = []
        if trail.known("is_multi_region_trail") and trail.get("is_multi_region_trail") is not True:
            missing.append("it only logs one region")
        if trail.known("enable_log_file_validation") and trail.get("enable_log_file_validation") is not True:
            missing.append("log file validation is off")
        if missing:
            yield trail, "; ".join(missing)


@rule(
    "PG011",
    "Database backups are turned off",
    "medium",
    "aws",
    ["CP-9"],
    risk="If data is lost or corrupted, there is no backup to restore from.",
    fix="Set backup_retention_period to at least 7 days.",
)
def rds_backups(plan: Plan) -> Iterator[Hit]:
    for db in plan.of_type("aws_db_instance"):
        if db.known("backup_retention_period") and db.get("backup_retention_period") == 0:
            yield db, "backup_retention_period is 0"


@rule(
    "PG012",
    "Server does not require IMDSv2",
    "medium",
    "aws",
    ["AC-3", "CM-6"],
    risk="A bug in an app on the server can be used to steal the server's AWS keys (this is how the 2019 Capital One breach worked).",
    fix='Add a metadata_options block with http_tokens = "required".',
)
def imdsv2(plan: Plan) -> Iterator[Hit]:
    for res in plan.of_type("aws_instance", "aws_launch_template"):
        if not res.known("metadata_options"):
            continue
        tokens = res.block("metadata_options").get("http_tokens")
        if tokens != "required":
            yield res, f"http_tokens is '{tokens or 'not set'}', so the old IMDSv1 still works"


@rule(
    "PG013",
    "KMS key rotation is not enabled",
    "medium",
    "aws",
    ["SC-12"],
    risk="A long-lived key increases exposure if it is ever compromised; rotating it limits the blast radius.",
    fix="Set enable_key_rotation = true on the aws_kms_key resource.",
)
def kms_key_rotation(plan: Plan) -> Iterator[Hit]:
    for key in plan.of_type("aws_kms_key"):
        # AWS only rotates symmetric encryption keys. Asymmetric and HMAC keys
        # cannot be rotated, so there is nothing for the user to fix.
        if key.get("customer_master_key_spec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT":
            continue
        if key.get("key_usage", "ENCRYPT_DECRYPT") != "ENCRYPT_DECRYPT":
            continue
        if key.known("enable_key_rotation") and key.get("enable_key_rotation") is not True:
            yield key, "enable_key_rotation is not true"


@rule(
    "PG014",
    "ECR repository does not scan images on push",
    "medium",
    "aws",
    ["SI-3", "SI-7"],
    risk="Vulnerable packages in container images go undetected until a container is already running.",
    fix="Set scan_on_push = true inside the image_scanning_configuration block.",
)
def ecr_scan_on_push(plan: Plan) -> Iterator[Hit]:
    for repo in plan.of_type("aws_ecr_repository"):
        if not repo.known("image_scanning_configuration"):
            continue
        if repo.block("image_scanning_configuration").get("scan_on_push") is not True:
            yield repo, "scan_on_push is not enabled"


@rule(
    "PG015",
    "Lambda function URL allows unauthenticated access",
    "high",
    "aws",
    ["AC-3", "SC-7"],
    risk="The function can be invoked by anyone on the internet without authenticating.",
    fix='Set authorization_type = "AWS_IAM" on the aws_lambda_function_url resource.',
)
def lambda_url_no_auth(plan: Plan) -> Iterator[Hit]:
    for url in plan.of_type("aws_lambda_function_url"):
        if url.get("authorization_type") == "NONE":
            yield url, 'authorization_type is "NONE"'


@rule(
    "PG016",
    "S3 bucket does not have server access logging enabled",
    "low",
    "aws",
    ["AU-2", "AU-12"],
    risk="Without access logs, there is no record of who read or modified the bucket contents.",
    fix="Add an aws_s3_bucket_logging block pointing to a target bucket for access logs.",
)
def s3_access_logging(plan: Plan) -> Iterator[Hit]:
    logging_resources = plan.of_type("aws_s3_bucket_logging")
    for bucket in plan.of_type("aws_s3_bucket"):
        if bucket.block("logging").get("target_bucket"):
            continue  # inline logging block present
        mine = [lg for lg in logging_resources if lg.points_to("bucket", bucket)]
        if not mine:
            yield bucket, "no server access logging is configured for this bucket"


@rule(
    "PG017",
    "S3 bucket has no lifecycle configuration",
    "low",
    "aws",
    ["CP-9"],
    risk="Old object versions and incomplete multipart uploads accumulate indefinitely, increasing storage costs and data exposure.",
    fix="Add an aws_s3_bucket_lifecycle_configuration for the bucket with rules that expire non-current versions and abort incomplete uploads.",
)
def s3_lifecycle(plan: Plan) -> Iterator[Hit]:
    lifecycle_resources = plan.of_type("aws_s3_bucket_lifecycle_configuration")
    for bucket in plan.of_type("aws_s3_bucket"):
        mine = [lc for lc in lifecycle_resources if lc.points_to("bucket", bucket)]
        if not mine:
            yield bucket, "no lifecycle configuration is attached to this bucket"


@rule(
    "PG018",
    "RDS instance or cluster does not have deletion protection enabled",
    "high",
    "aws",
    ["CP-9"],
    risk="Without deletion protection, a terraform destroy or accidental apply can permanently delete a production database.",
    fix="Set deletion_protection = true on the aws_db_instance or aws_rds_cluster resource.",
)
def rds_deletion_protection(plan: Plan) -> Iterator[Hit]:
    for res in plan.of_type("aws_db_instance", "aws_rds_cluster"):
        # Terraform shows an unset bool as false. A missing value means it is
        # only known after apply, so there is nothing to judge yet.
        if res.known("deletion_protection") and res.get("deletion_protection") is not True:
            yield res, "deletion_protection is not set to true"


@rule(
    "PG020",
    "SQS queue does not use KMS encryption",
    "medium",
    "aws",
    ["SC-28"],
    risk="Messages at rest are not encrypted with a customer-managed key, reducing control over data confidentiality.",
    fix="Set kms_master_key_id to a KMS key ARN or alias on the aws_sqs_queue resource.",
)
def sqs_kms_encryption(plan: Plan) -> Iterator[Hit]:
    for queue in plan.of_type("aws_sqs_queue"):
        # A key made in the same plan is unknown until apply and is left out
        # of the plan values, so only flag a value that is known and empty.
        if queue.known("kms_master_key_id") and not queue.get("kms_master_key_id"):
            yield queue, "kms_master_key_id is not set"


@rule(
    "PG021",
    "RDS instance or cluster has insufficient backup retention period",
    "medium",
    "aws",
    ["CP-9"],
    risk="A short or zero backup retention window limits recovery options after accidental deletion or data corruption.",
    fix="Set backup_retention_period to at least 7 on the aws_db_instance or aws_rds_cluster resource.",
)
def rds_backup_retention(plan: Plan) -> Iterator[Hit]:
    for res in plan.of_type("aws_db_instance", "aws_rds_cluster"):
        retention = res.get("backup_retention_period")
        if retention is None and res.refs.get("backup_retention_period"):
            continue  # points at another resource, so the value is only known after apply
        if retention is None or int(retention) < 7:
            period_str = str(retention) if retention is not None else "unset"
            yield res, f"backup_retention_period is {period_str}, recommended minimum is 7 days"


@rule(
    "PG019",
    "ECS task definition has containers without log configuration",
    "medium",
    "aws",
    ["AU-2", "AU-12"],
    risk="Container stdout/stderr is silently discarded, leaving no audit trail for incident investigation.",
    fix="Add a logConfiguration block (e.g. awslogs driver) to every container_definitions entry.",
)
def ecs_task_log_config(plan: Plan) -> Iterator[Hit]:
    import json

    for task in plan.of_type("aws_ecs_task_definition"):
        raw = task.get("container_definitions")
        if not raw:
            continue
        try:
            containers = json.loads(raw) if isinstance(raw, str) else raw
        except (ValueError, TypeError):
            continue
        if not isinstance(containers, list):
            continue
        missing = [c.get("name", "<unnamed>") for c in containers if not c.get("logConfiguration")]
        if missing:
            yield task, f"container(s) have no logConfiguration: {', '.join(missing)}"

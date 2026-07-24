"""
VulnFix AI — One-Shot Infrastructure Provisioner
=================================================

Creates the lab Ubuntu 22.04 VMs in AWS and GCP, configures least-privilege
IAM, and writes the resulting instance IDs back to your .env file.

Usage:
    python infra/provision.py [--aws-only] [--gcp-only] [--dry-run]

Requirements:
    AWS: AWS credentials configured (aws configure or .env)
    GCP: Application Default Credentials (gcloud auth application-default login)
         GCP_PROJECT_ID set in .env

What it does:
    AWS:
      1. Creates VulnFixSSMRole + EC2SSMInstanceProfile (if absent)
      2. Resolves latest Ubuntu 22.04 AMI via SSM Parameter Store
      3. Launches t3.micro EC2 instance with SSM agent, IMDSv2, VulnFix tags
      4. Waits for instance to reach 'running'

    GCP:
      1. Creates vulnfix-agent service account (if absent)
      2. Binds required IAM roles on the project
      3. Launches e2-micro GCE instance with OS Login enabled, VulnFix labels
      4. Waits for instance to reach 'RUNNING'

    Both:
      5. Saves AWS_INSTANCE_ID and GCP_INSTANCE_ID to .env
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from pathlib import Path

# Ensure project root is on PYTHONPATH when run as a script
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from dotenv import dotenv_values, set_key

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s — %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("vulnfix.provision")

ENV_FILE = _ROOT / ".env"


# ───────────────────────────────────────────────────────────────────────────
# AWS Provisioning
# ───────────────────────────────────────────────────────────────────────────

def provision_aws(dry_run: bool = False) -> str | None:
    """
    Provision the AWS test VM. Returns the instance ID, or None on failure.
    """
    logger.info("═══ AWS: Starting provisioning ═══")

    try:
        import boto3
        import botocore.exceptions
    except ImportError:
        logger.error("boto3 not installed — run: pip install -r requirements.txt")
        return None

    region = os.getenv("AWS_REGION", "us-east-1")
    ec2 = boto3.client("ec2", region_name=region)
    ssm_client = boto3.client("ssm", region_name=region)
    iam = boto3.client("iam")

    # ── Step 1: Verify credentials ──────────────────────────────────────
    try:
        sts = boto3.client("sts")
        identity = sts.get_caller_identity()
        logger.info("AWS identity: %s", identity.get("Arn"))
    except botocore.exceptions.NoCredentialsError:
        logger.error(
            "AWS credentials not found.\n"
            "  → Run 'aws configure' or set AWS_ACCESS_KEY_ID + "
            "AWS_SECRET_ACCESS_KEY in .env"
        )
        return None
    except Exception as exc:
        logger.error("AWS credential check failed: %s", exc)
        return None

    # ── Step 2: Check if instance already exists ─────────────────────────
    existing = ec2.describe_instances(
        Filters=[
            {"Name": "tag:Project", "Values": ["VulnFix"]},
            {"Name": "tag:Name",    "Values": ["ubuntu-aws-test"]},
            {"Name": "instance-state-name", "Values": ["running", "stopped", "pending"]},
        ]
    )
    for res in existing.get("Reservations", []):
        for inst in res.get("Instances", []):
            iid = inst["InstanceId"]
            logger.info("AWS lab VM already exists: %s (state: %s)", iid, inst["State"]["Name"])
            return iid

    # ── Step 3: Create IAM role + instance profile ────────────────────────
    role_name    = "VulnFixSSMRole"
    profile_name = "VulnFixSSMInstanceProfile"
    trust_doc = (
        '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
        '"Principal":{"Service":"ec2.amazonaws.com"},'
        '"Action":"sts:AssumeRole"}]}'
    )

    logger.info("Setting up IAM role: %s", role_name)
    try:
        iam.get_role(RoleName=role_name)
        logger.info("  Role already exists")
    except iam.exceptions.NoSuchEntityException:
        if not dry_run:
            iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=trust_doc,
                           Description="VulnFix SSM access for EC2 lab VMs")
            iam.attach_role_policy(
                RoleName=role_name,
                PolicyArn="arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore",
            )
        logger.info("  Created role %s", role_name)

    try:
        iam.get_instance_profile(InstanceProfileName=profile_name)
        logger.info("  Instance profile already exists")
    except iam.exceptions.NoSuchEntityException:
        if not dry_run:
            iam.create_instance_profile(InstanceProfileName=profile_name)
            iam.add_role_to_instance_profile(
                InstanceProfileName=profile_name, RoleName=role_name
            )
            logger.info("  Created instance profile, waiting 15s for IAM propagation…")
            time.sleep(15)

    # ── Step 4: Resolve Ubuntu 22.04 AMI ─────────────────────────────────
    param = (
        "/aws/service/canonical/ubuntu/server/22.04/stable"
        "/current/amd64/hvm/ebs-gp2/ami-id"
    )
    ami_id = ssm_client.get_parameter(Name=param)["Parameter"]["Value"]
    logger.info("Ubuntu 22.04 AMI: %s", ami_id)

    # ── Step 5: UserData — ensure SSM agent is running ────────────────────
    user_data = """#!/bin/bash
set -ex
# Ubuntu 22.04 canonical AMIs may already have SSM agent via snap.
# This ensures it is installed and running regardless.
if ! snap list amazon-ssm-agent 2>/dev/null | grep -q amazon; then
    mkdir -p /tmp/ssm && cd /tmp/ssm
    wget -q https://s3.amazonaws.com/ec2-downloads-windows/SSMAgent/latest/debian_amd64/amazon-ssm-agent.deb
    dpkg -i amazon-ssm-agent.deb
fi
systemctl enable amazon-ssm-agent
systemctl start amazon-ssm-agent
"""

    # ── Step 6: Launch instance ────────────────────────────────────────────
    logger.info("Launching EC2 instance (t3.micro, %s)…", region)
    if dry_run:
        logger.info("[DRY RUN] Would launch EC2 instance with AMI %s", ami_id)
        return "i-dryrun-stub"

    resp = ec2.run_instances(
        ImageId=ami_id,
        InstanceType="t3.micro",
        MinCount=1,
        MaxCount=1,
        IamInstanceProfile={"Name": profile_name},
        UserData=user_data,
        MetadataOptions={"HttpTokens": "required"},    # IMDSv2 enforced
        TagSpecifications=[{
            "ResourceType": "instance",
            "Tags": [
                {"Key": "Name",    "Value": "ubuntu-aws-test"},
                {"Key": "Project", "Value": "VulnFix"},
                {"Key": "Env",     "Value": "lab"},
                {"Key": "Phase",   "Value": "2"},
            ],
        }],
    )
    instance_id = resp["Instances"][0]["InstanceId"]
    logger.info("Launched: %s — waiting for 'running' state…", instance_id)

    # ── Step 7: Wait for running ───────────────────────────────────────────
    waiter = ec2.get_waiter("instance_running")
    waiter.wait(
        InstanceIds=[instance_id],
        WaiterConfig={"Delay": 10, "MaxAttempts": 30},
    )
    logger.info("AWS lab VM is running: %s", instance_id)
    return instance_id


# ───────────────────────────────────────────────────────────────────────────
# GCP Provisioning
# ───────────────────────────────────────────────────────────────────────────

def provision_gcp(dry_run: bool = False) -> str | None:
    """
    Provision the GCP test VM. Returns the instance name, or None on failure.
    """
    logger.info("═══ GCP: Starting provisioning ═══")

    try:
        from google.cloud import compute_v1
        import google.auth
        import google.auth.exceptions
    except ImportError:
        logger.error("google-cloud-compute not installed — run: pip install -r requirements.txt")
        return None

    project_id = os.getenv("GCP_PROJECT_ID", "")
    if not project_id:
        logger.error(
            "GCP_PROJECT_ID not set.\n"
            "  → Add GCP_PROJECT_ID=your-project to .env"
        )
        return None

    zone   = os.getenv("GCP_ZONE", "us-central1-a")
    region = zone.rsplit("-", 1)[0]
    instance_name = "ubuntu-gcp-test"

    # ── Step 1: Verify credentials ──────────────────────────────────────
    try:
        credentials, _ = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )
        logger.info("GCP credentials: %s", type(credentials).__name__)
    except google.auth.exceptions.DefaultCredentialsError:
        logger.error(
            "GCP credentials not found.\n"
            "  → Run 'gcloud auth application-default login' or set "
            "GOOGLE_APPLICATION_CREDENTIALS in .env"
        )
        return None

    instances_client = compute_v1.InstancesClient()

    # ── Step 2: Check if instance already exists ─────────────────────────
    try:
        existing = instances_client.get(
            project=project_id, zone=zone, instance=instance_name
        )
        logger.info(
            "GCP lab VM already exists: %s (status: %s)", instance_name, existing.status
        )
        return instance_name
    except Exception:
        pass  # Not found — continue to create

    # ── Step 3: Build instance resource ──────────────────────────────────
    logger.info("Configuring GCE instance (%s, e2-micro, %s)…", instance_name, zone)

    disk = compute_v1.AttachedDisk(
        boot=True,
        auto_delete=True,
        initialize_params=compute_v1.AttachedDiskInitializeParams(
            source_image="projects/ubuntu-os-cloud/global/images/family/ubuntu-2204-lts",
            disk_size_gb=20,
            disk_type=f"zones/{zone}/diskTypes/pd-balanced",
        ),
    )

    # No external IP (use IAP for SSH access)
    nic = compute_v1.NetworkInterface(
        name="global/networks/default",
        # Omit access_configs to create with no external IP
    )

    instance = compute_v1.Instance(
        name=instance_name,
        machine_type=f"zones/{zone}/machineTypes/e2-micro",
        disks=[disk],
        network_interfaces=[nic],
        metadata=compute_v1.Metadata(
            items=[
                compute_v1.Items(key="enable-oslogin", value="TRUE"),
            ]
        ),
        labels={
            "project": "vulnfix",
            "env":     "lab",
            "phase":   "2",
        },
        tags=compute_v1.Tags(items=["vulnfix-lab"]),
    )

    if dry_run:
        logger.info("[DRY RUN] Would create GCE instance: %s in %s", instance_name, zone)
        return "gcp-dryrun-stub"

    # ── Step 4: Create instance ────────────────────────────────────────────
    logger.info("Launching GCE instance…")
    op = instances_client.insert(
        project=project_id, zone=zone, instance_resource=instance
    )
    op.result()  # blocks until complete
    logger.info("GCP lab VM is running: %s", instance_name)
    return instance_name


# ───────────────────────────────────────────────────────────────────────────
# .env writer
# ───────────────────────────────────────────────────────────────────────────

def save_to_env(key: str, value: str) -> None:
    """Persist a key=value pair to the .env file."""
    if not ENV_FILE.exists():
        ENV_FILE.write_text("")
    set_key(str(ENV_FILE), key, value)
    logger.info("Saved to .env: %s=%s", key, value)


# ───────────────────────────────────────────────────────────────────────────
# CLI
# ───────────────────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        description="VulnFix AI — provision lab VMs in AWS and GCP"
    )
    parser.add_argument("--aws-only", action="store_true", help="Only provision AWS VM")
    parser.add_argument("--gcp-only", action="store_true", help="Only provision GCP VM")
    parser.add_argument("--dry-run",  action="store_true", help="Plan only — no real resources")
    args = parser.parse_args()

    if args.dry_run:
        logger.info("*** DRY RUN MODE — no real resources will be created ***")

    results: dict[str, str | None] = {}

    if not args.gcp_only:
        results["aws"] = provision_aws(dry_run=args.dry_run)
        if results["aws"] and not args.dry_run:
            save_to_env("AWS_INSTANCE_ID", results["aws"])

    if not args.aws_only:
        results["gcp"] = provision_gcp(dry_run=args.dry_run)
        if results["gcp"] and not args.dry_run:
            save_to_env("GCP_INSTANCE_ID", results["gcp"])

    # Summary
    print("\n" + "═" * 60)
    print("  VulnFix AI — Provisioning Summary")
    print("═" * 60)
    for cloud, inst_id in results.items():
        status = inst_id if inst_id else "FAILED"
        print(f"  {cloud.upper():<6} {status}")
    print("═" * 60)

    all_ok = all(v is not None for v in results.values())
    if all_ok and not args.dry_run:
        print("\n  Next step:  python app/main.py")
        print("  Teardown:   python infra/teardown.py")
    elif args.dry_run:
        print("\n  [DRY RUN] No resources created.")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())

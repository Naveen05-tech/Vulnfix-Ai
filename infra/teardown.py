"""
VulnFix AI — Lab VM Teardown
=============================

Terminates the lab VMs created by infra/provision.py and cleans up
VulnFix-tagged EBS snapshots and GCP disk snapshots.

Usage:
    python infra/teardown.py [--aws-only] [--gcp-only] [--confirm]

CAUTION: This permanently terminates the lab VMs.
         All data on their disks will be lost.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from dotenv import load_dotenv
load_dotenv(str(_ROOT / ".env"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s — %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("vulnfix.teardown")


# ───────────────────────────────────────────────────────────────────────────
# AWS Teardown
# ───────────────────────────────────────────────────────────────────────────

def teardown_aws(instance_id: str | None, confirm: bool) -> bool:
    try:
        import boto3
        import botocore.exceptions
    except ImportError:
        logger.error("boto3 not installed")
        return False

    region = os.getenv("AWS_REGION", "us-east-1")
    ec2 = boto3.client("ec2", region_name=region)

    # Find all VulnFix lab VMs (use env var ID or tag-based discovery)
    filters = [
        {"Name": "tag:Project", "Values": ["VulnFix"]},
        {"Name": "instance-state-name", "Values": ["running", "stopped", "pending"]},
    ]
    if instance_id:
        filters.append({"Name": "instance-id", "Values": [instance_id]})

    try:
        resp = ec2.describe_instances(Filters=filters)
    except botocore.exceptions.NoCredentialsError:
        logger.error("AWS credentials not configured")
        return False

    ids = []
    for res in resp.get("Reservations", []):
        for inst in res.get("Instances", []):
            ids.append(inst["InstanceId"])
            logger.info("Found AWS VM to terminate: %s (%s)", inst["InstanceId"], inst["State"]["Name"])

    if not ids:
        logger.info("No AWS VulnFix lab VMs found to terminate")
        return True

    if not confirm:
        print(f"\n  Will TERMINATE {len(ids)} AWS instance(s): {ids}")
        ans = input("  Type 'yes' to confirm: ").strip().lower()
        if ans != "yes":
            logger.info("AWS teardown cancelled")
            return False

    ec2.terminate_instances(InstanceIds=ids)
    logger.info("Terminated: %s", ids)

    # Clean up VulnFix snapshots
    snaps = ec2.describe_snapshots(
        Filters=[{"Name": "tag:Project", "Values": ["VulnFix"]}],
        OwnerIds=["self"],
    )
    for snap in snaps.get("Snapshots", []):
        ec2.delete_snapshot(SnapshotId=snap["SnapshotId"])
        logger.info("Deleted snapshot: %s", snap["SnapshotId"])

    return True


# ───────────────────────────────────────────────────────────────────────────
# GCP Teardown
# ───────────────────────────────────────────────────────────────────────────

def teardown_gcp(instance_name: str | None, confirm: bool) -> bool:
    try:
        from google.cloud import compute_v1
    except ImportError:
        logger.error("google-cloud-compute not installed")
        return False

    project_id = os.getenv("GCP_PROJECT_ID", "")
    zone       = os.getenv("GCP_ZONE", "us-central1-a")

    if not project_id:
        logger.error("GCP_PROJECT_ID not set in .env")
        return False

    instances_client  = compute_v1.InstancesClient()
    snapshots_client  = compute_v1.SnapshotsClient()

    # Discover VulnFix instances
    names_to_delete: list[str] = []
    if instance_name:
        names_to_delete = [instance_name]
    else:
        try:
            req = compute_v1.ListInstancesRequest(
                project=project_id, zone=zone, filter="labels.project=vulnfix"
            )
            for inst in instances_client.list(request=req):
                if inst.status not in ("TERMINATED",):
                    names_to_delete.append(inst.name)
                    logger.info("Found GCP VM to delete: %s (%s)", inst.name, inst.status)
        except Exception as exc:
            logger.error("GCP instance discovery failed: %s", exc)
            return False

    if not names_to_delete:
        logger.info("No GCP VulnFix lab VMs found to delete")
        return True

    if not confirm:
        print(f"\n  Will DELETE {len(names_to_delete)} GCP instance(s): {names_to_delete}")
        ans = input("  Type 'yes' to confirm: ").strip().lower()
        if ans != "yes":
            logger.info("GCP teardown cancelled")
            return False

    for name in names_to_delete:
        try:
            op = instances_client.delete(project=project_id, zone=zone, instance=name)
            op.result()
            logger.info("Deleted GCP VM: %s", name)
        except Exception as exc:
            logger.error("Failed to delete %s: %s", name, exc)

    # Clean up VulnFix snapshots
    try:
        req = compute_v1.ListSnapshotsRequest(
            project=project_id, filter="labels.project=vulnfix"
        )
        for snap in snapshots_client.list(request=req):
            op = snapshots_client.delete(project=project_id, snapshot=snap.name)
            op.result()
            logger.info("Deleted GCP snapshot: %s", snap.name)
    except Exception as exc:
        logger.warning("Snapshot cleanup failed (non-fatal): %s", exc)

    return True


# ───────────────────────────────────────────────────────────────────────────
# CLI
# ───────────────────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        description="VulnFix AI — terminate lab VMs and clean up resources"
    )
    parser.add_argument("--aws-only",  action="store_true")
    parser.add_argument("--gcp-only",  action="store_true")
    parser.add_argument("--confirm",   action="store_true",
                        help="Skip interactive confirmation prompt")
    args = parser.parse_args()

    aws_id  = os.getenv("AWS_INSTANCE_ID")
    gcp_id  = os.getenv("GCP_INSTANCE_ID")

    results: dict[str, bool] = {}

    if not args.gcp_only:
        results["aws"] = teardown_aws(aws_id, confirm=args.confirm)

    if not args.aws_only:
        results["gcp"] = teardown_gcp(gcp_id, confirm=args.confirm)

    print("\n" + "═" * 60)
    print("  VulnFix AI — Teardown Summary")
    print("═" * 60)
    for cloud, ok in results.items():
        print(f"  {cloud.upper():<6} {'OK' if ok else 'FAILED'}")
    print("═" * 60)

    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())

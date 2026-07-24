"""
AWS cloud provider adapter.

Attempts to use real boto3 calls when AWS credentials are configured.
Falls back to stub data gracefully when credentials are absent so the
rest of the application can still run locally without cloud access.

Credential priority (boto3 standard chain):
  1. Environment variables (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY)
  2. ~/.aws/credentials
  3. IAM instance role (when running on EC2)
  4. SSO / assume-role profiles

Phase 5 will add: retry logic, pagination, multi-region support.
"""

from __future__ import annotations

import logging
import os
import time
from typing import Any, Optional

from app.cloud.base import CloudProvider, CommandResult, VMInfo

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Lazy imports — boto3 is optional until credentials are configured
# ---------------------------------------------------------------------------

def _import_boto3():
    """Import boto3, raising ImportError with a helpful message if missing."""
    try:
        import boto3
        import botocore.exceptions
        return boto3, botocore.exceptions
    except ImportError:
        raise ImportError(
            "boto3 is not installed. Run: pip install -r requirements.txt"
        )


# ---------------------------------------------------------------------------
# Stub data used when credentials are absent
# ---------------------------------------------------------------------------

_STUB_VMS = [
    VMInfo(
        vm_id="i-0abc123def456stub",
        name="ubuntu-aws-test",
        cloud="aws",
        region="us-east-1",
        status="running",
        os="ubuntu",
        public_ip=None,
        private_ip="10.0.1.10",
        tags={"Project": "VulnFix", "Env": "lab", "Name": "ubuntu-aws-test"},
        extra={"stub": True},
    )
]

_STUB_MODE_WARNED = False


def _warn_stub_mode(reason: str) -> None:
    global _STUB_MODE_WARNED
    if not _STUB_MODE_WARNED:
        logger.warning(
            "AWSProvider: falling back to STUB mode. Reason: %s\n"
            "  → Configure AWS credentials (aws configure or .env) to use real EC2.",
            reason,
        )
        _STUB_MODE_WARNED = True


# ---------------------------------------------------------------------------
# Helper: map EC2 instance dict → VMInfo
# ---------------------------------------------------------------------------

def _ec2_instance_to_vminfo(inst: dict, region: str) -> VMInfo:
    """Convert a raw EC2 instance dict from describe_instances → VMInfo."""
    tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
    name = tags.get("Name", inst["InstanceId"])

    # Detect OS from platform / image name heuristic
    platform = inst.get("Platform", "").lower()
    os_name = "windows" if "windows" in platform else "ubuntu"

    return VMInfo(
        vm_id=inst["InstanceId"],
        name=name,
        cloud="aws",
        region=region,
        status=inst["State"]["Name"],           # running | stopped | terminated …
        os=os_name,
        public_ip=inst.get("PublicIpAddress"),
        private_ip=inst.get("PrivateIpAddress"),
        tags=tags,
        extra={
            "instance_type": inst.get("InstanceType"),
            "launch_time": str(inst.get("LaunchTime", "")),
            "image_id": inst.get("ImageId"),
            "subnet_id": inst.get("SubnetId"),
            "vpc_id": inst.get("VpcId"),
        },
    )


# ---------------------------------------------------------------------------
# AWSProvider
# ---------------------------------------------------------------------------

class AWSProvider(CloudProvider):
    """
    AWS adapter using EC2 + Systems Manager (SSM).

    Tries real boto3 calls first; silently falls back to stub data if
    credentials are not configured so local development is unaffected.
    """

    def __init__(self, region: str = "us-east-1") -> None:
        self.region = region
        self._ec2 = None
        self._ssm = None
        self._iam = None
        self._creds_ok: Optional[bool] = None   # None = not yet checked

    # ------------------------------------------------------------------ #
    # Internal: lazy credential check
    # ------------------------------------------------------------------ #

    def _ensure_clients(self) -> bool:
        """
        Lazily initialise boto3 clients and verify credentials.

        Returns True if real AWS calls can be made, False for stub mode.
        """
        if self._creds_ok is not None:
            return self._creds_ok

        try:
            boto3, botocore_exc = _import_boto3()
            self._ec2 = boto3.client("ec2", region_name=self.region)
            self._ssm = boto3.client("ssm", region_name=self.region)
            self._iam = boto3.client("iam", region_name=self.region)

            # Cheap call to verify credentials work
            self._ec2.describe_instances(MaxResults=5)
            self._creds_ok = True
            logger.info("AWSProvider: credentials verified — using real EC2/SSM.")

        except ImportError as exc:
            _warn_stub_mode(str(exc))
            self._creds_ok = False

        except Exception as exc:
            # Covers NoCredentialsError, ClientError, EndpointResolutionError, etc.
            _warn_stub_mode(type(exc).__name__ + ": " + str(exc))
            self._creds_ok = False

        return self._creds_ok

    # ------------------------------------------------------------------ #
    # CloudProvider interface
    # ------------------------------------------------------------------ #

    @property
    def cloud_name(self) -> str:
        return "aws"

    # --- VM discovery ---

    def list_vms(self, tag_filter: Optional[dict[str, str]] = None) -> list[VMInfo]:
        """List EC2 instances tagged Project=VulnFix (or any tag_filter provided)."""
        if not self._ensure_clients():
            vms = list(_STUB_VMS)
            if tag_filter:
                vms = [v for v in vms if all(v.tags.get(k) == val for k, val in tag_filter.items())]
            return vms

        try:
            filters = [{"Name": "tag:Project", "Values": ["VulnFix"]}]
            if tag_filter:
                for k, v in tag_filter.items():
                    filters.append({"Name": f"tag:{k}", "Values": [v]})

            # Exclude terminated instances
            filters.append({"Name": "instance-state-name",
                            "Values": ["pending", "running", "stopping", "stopped"]})

            resp = self._ec2.describe_instances(Filters=filters)
            vms = []
            for reservation in resp.get("Reservations", []):
                for inst in reservation.get("Instances", []):
                    vms.append(_ec2_instance_to_vminfo(inst, self.region))
            return vms

        except Exception as exc:
            logger.error("AWSProvider.list_vms failed: %s — returning stub data", exc)
            return list(_STUB_VMS)

    def get_vm(self, vm_id: str) -> VMInfo:
        """Retrieve a single EC2 instance by ID."""
        if not self._ensure_clients():
            for vm in _STUB_VMS:
                if vm.vm_id == vm_id:
                    return vm
            raise ValueError(f"AWS stub VM not found: {vm_id}")

        try:
            resp = self._ec2.describe_instances(InstanceIds=[vm_id])
            reservations = resp.get("Reservations", [])
            if not reservations or not reservations[0].get("Instances"):
                raise ValueError(f"AWS VM not found: {vm_id}")
            return _ec2_instance_to_vminfo(reservations[0]["Instances"][0], self.region)
        except Exception as exc:
            raise ValueError(f"AWSProvider.get_vm({vm_id}) failed: {exc}") from exc

    # --- Remote execution ---

    def execute_command(self, vm: VMInfo, command: str) -> CommandResult:
        """
        Run *command* on the target EC2 instance via SSM Run Command.

        The instance must have the AmazonSSMManagedInstanceCore IAM policy
        and the SSM agent running. No port 22 required.
        """
        if not self._ensure_clients():
            logger.debug("AWSProvider: stub execute_command(%s)", command)
            return CommandResult(
                exit_code=0,
                stdout="(stub — no real command executed)",
                stderr="",
                command=command,
            )

        try:
            resp = self._ssm.send_command(
                InstanceIds=[vm.vm_id],
                DocumentName="AWS-RunShellScript",
                Parameters={"commands": [command]},
                TimeoutSeconds=60,
            )
            command_id = resp["Command"]["CommandId"]

            # Poll until complete (max 60s)
            for _ in range(12):
                time.sleep(5)
                inv = self._ssm.get_command_invocation(
                    CommandId=command_id,
                    InstanceId=vm.vm_id,
                )
                if inv["Status"] not in ("Pending", "InProgress", "Delayed"):
                    return CommandResult(
                        exit_code=0 if inv["Status"] == "Success" else 1,
                        stdout=inv.get("StandardOutputContent", ""),
                        stderr=inv.get("StandardErrorContent", ""),
                        command=command,
                    )

            return CommandResult(exit_code=1, stdout="", stderr="SSM command timed out", command=command)

        except Exception as exc:
            logger.error("AWSProvider.execute_command failed: %s", exc)
            return CommandResult(exit_code=1, stdout="", stderr=str(exc), command=command)

    # --- Backup / snapshot ---

    def create_snapshot(
        self,
        vm: VMInfo,
        description: str = "",
        tags: Optional[dict[str, str]] = None,
    ) -> str:
        """Create an EBS snapshot of the VM's root volume."""
        if not self._ensure_clients():
            snap_id = f"snap-stub-{vm.vm_id[-8:]}"
            logger.debug("AWSProvider: stub create_snapshot -> %s", snap_id)
            return snap_id

        try:
            # Find root volume
            resp = self._ec2.describe_instances(InstanceIds=[vm.vm_id])
            inst = resp["Reservations"][0]["Instances"][0]
            root_dev = inst.get("RootDeviceName", "/dev/xvda")
            vol_id = None
            for bdm in inst.get("BlockDeviceMappings", []):
                if bdm["DeviceName"] == root_dev:
                    vol_id = bdm["Ebs"]["VolumeId"]
                    break

            if not vol_id:
                raise ValueError(f"Could not find root volume for {vm.vm_id}")

            snap = self._ec2.create_snapshot(
                VolumeId=vol_id,
                Description=f"VulnFix pre-remediation snapshot for {vm.vm_id}",
                TagSpecifications=[{
                    "ResourceType": "snapshot",
                    "Tags": [
                        {"Key": "Project", "Value": "VulnFix"},
                        {"Key": "SourceInstance", "Value": vm.vm_id},
                    ],
                }],
            )
            logger.info("AWSProvider: created snapshot %s for %s", snap["SnapshotId"], vm.vm_id)
            return snap["SnapshotId"]

        except Exception as exc:
            logger.error("AWSProvider.create_snapshot failed: %s", exc)
            raise

    def delete_snapshot(self, snapshot_id: str) -> None:
        if not self._ensure_clients():
            logger.debug("AWSProvider: stub delete_snapshot(%s)", snapshot_id)
            return
        try:
            self._ec2.delete_snapshot(SnapshotId=snapshot_id)
            logger.info("AWSProvider: deleted snapshot %s", snapshot_id)
        except Exception as exc:
            logger.error("AWSProvider.delete_snapshot failed: %s", exc)

    # --- Health & rollback ---

    def get_vm_health(self, vm: VMInfo) -> dict[str, Any]:
        """
        Return a health summary for the VM.

        Uses describe_instance_status which provides two checks:
        - SystemStatus: AWS hardware health
        - InstanceStatus: OS/kernel health
        """
        if not self._ensure_clients():
            return {"reachable": True, "cpu_ok": True, "disk_ok": True, "source": "stub"}

        try:
            resp = self._ec2.describe_instance_status(
                InstanceIds=[vm.vm_id],
                IncludeAllInstances=True,
            )
            statuses = resp.get("InstanceStatuses", [])
            if not statuses:
                return {"reachable": False, "cpu_ok": False, "disk_ok": False,
                        "source": "aws", "error": "No status returned"}

            s = statuses[0]
            sys_ok  = s["SystemStatus"]["Status"] == "ok"
            inst_ok = s["InstanceStatus"]["Status"] == "ok"
            state   = s["InstanceState"]["Name"]

            return {
                "reachable": state == "running",
                "cpu_ok":    inst_ok,
                "disk_ok":   sys_ok,
                "source":    "aws",
                "state":     state,
                "system_status":   s["SystemStatus"]["Status"],
                "instance_status": s["InstanceStatus"]["Status"],
            }
        except Exception as exc:
            logger.error("AWSProvider.get_vm_health failed: %s", exc)
            return {"reachable": False, "cpu_ok": False, "disk_ok": False,
                    "source": "aws", "error": str(exc)}

    def rollback(self, vm: VMInfo, snapshot_id: str) -> bool:
        """Restore VM to snapshot state. Phase 8 implementation."""
        logger.info(
            "AWSProvider.rollback: Phase 8 will restore %s to %s", vm.vm_id, snapshot_id
        )
        return False  # Not yet implemented

    # ------------------------------------------------------------------ #
    # Phase 2 extra: IAM setup helper (called by infra/provision.py)
    # ------------------------------------------------------------------ #

    def ensure_ssm_role(self) -> str:
        """
        Create VulnFixSSMRole + EC2SSMInstanceProfile if they don't exist.

        Returns the instance profile name.
        """
        if not self._ensure_clients():
            logger.debug("AWSProvider: stub ensure_ssm_role")
            return "VulnFixSSMInstanceProfile"

        role_name    = "VulnFixSSMRole"
        profile_name = "VulnFixSSMInstanceProfile"
        trust_doc    = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
        managed_arn  = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"

        # Create role if missing
        try:
            self._iam.get_role(RoleName=role_name)
            logger.info("IAM role %s already exists", role_name)
        except self._iam.exceptions.NoSuchEntityException:
            self._iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=trust_doc)
            self._iam.attach_role_policy(RoleName=role_name, PolicyArn=managed_arn)
            logger.info("Created IAM role %s", role_name)

        # Create instance profile if missing
        try:
            self._iam.get_instance_profile(InstanceProfileName=profile_name)
            logger.info("Instance profile %s already exists", profile_name)
        except self._iam.exceptions.NoSuchEntityException:
            self._iam.create_instance_profile(InstanceProfileName=profile_name)
            self._iam.add_role_to_instance_profile(
                InstanceProfileName=profile_name, RoleName=role_name
            )
            logger.info("Created instance profile %s", profile_name)
            time.sleep(10)  # IAM propagation delay

        return profile_name

    def resolve_ubuntu_ami(self) -> str:
        """
        Resolve the latest Ubuntu 22.04 AMI ID for this region
        via the AWS-maintained SSM Parameter Store path.
        """
        if not self._ensure_clients():
            return "ami-stub-ubuntu2204"

        param = (
            "/aws/service/canonical/ubuntu/server/22.04/stable"
            "/current/amd64/hvm/ebs-gp2/ami-id"
        )
        resp = self._ssm.get_parameter(Name=param)
        return resp["Parameter"]["Value"]

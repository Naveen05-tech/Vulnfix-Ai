"""AWS cloud provider adapter (stub — Phase 5 will fully implement this)."""

from __future__ import annotations

from typing import Any, Optional

from app.cloud.base import CloudProvider, CommandResult, VMInfo


class AWSProvider(CloudProvider):
    """
    AWS adapter using EC2 + Systems Manager (SSM).

    Phase 2 / 5 will wire this up to boto3.  Right now every method
    returns realistic-looking stub data so the rest of the application
    can be developed without real AWS credentials.
    """

    def __init__(self, region: str = "us-east-1") -> None:
        self.region = region
        self._stub_vms: list[VMInfo] = [
            VMInfo(
                vm_id="i-0abc123def456stub",
                name="ubuntu-aws-test",
                cloud="aws",
                region=region,
                status="running",
                os="ubuntu",
                public_ip="54.0.0.1",
                private_ip="10.0.1.10",
                tags={"Project": "VulnFix", "Env": "lab"},
            )
        ]

    @property
    def cloud_name(self) -> str:
        return "aws"

    # ------------------------------------------------------------------ #
    # VM discovery
    # ------------------------------------------------------------------ #

    def list_vms(self, tag_filter: Optional[dict[str, str]] = None) -> list[VMInfo]:
        """Return stub AWS VM list.  Phase 5: replace with boto3 EC2 call."""
        if tag_filter:
            return [
                vm for vm in self._stub_vms
                if all(vm.tags.get(k) == v for k, v in tag_filter.items())
            ]
        return list(self._stub_vms)

    def get_vm(self, vm_id: str) -> VMInfo:
        """Look up a VM by instance ID."""
        for vm in self._stub_vms:
            if vm.vm_id == vm_id:
                return vm
        raise ValueError(f"AWS VM not found: {vm_id}")

    # ------------------------------------------------------------------ #
    # Remote execution
    # ------------------------------------------------------------------ #

    def execute_command(self, vm: VMInfo, command: str) -> CommandResult:
        """
        Stub: simulate SSM SendCommand.
        Phase 5: use boto3 ssm_client.send_command().
        """
        print(f"  [AWS-STUB] Would run via SSM on {vm.vm_id}: {command!r}")
        return CommandResult(
            exit_code=0,
            stdout="(stub output — no real command executed)",
            stderr="",
            command=command,
        )

    # ------------------------------------------------------------------ #
    # Backup / snapshot
    # ------------------------------------------------------------------ #

    def create_snapshot(self, vm: VMInfo) -> str:
        """Stub: simulate EBS snapshot creation."""
        snap_id = f"snap-stub-{vm.vm_id[-8:]}"
        print(f"  [AWS-STUB] Created EBS snapshot {snap_id} for {vm.vm_id}")
        return snap_id

    def delete_snapshot(self, snapshot_id: str) -> None:
        print(f"  [AWS-STUB] Deleted snapshot {snapshot_id}")

    # ------------------------------------------------------------------ #
    # Health & rollback
    # ------------------------------------------------------------------ #

    def get_vm_health(self, vm: VMInfo) -> dict[str, Any]:
        return {"reachable": True, "cpu_ok": True, "disk_ok": True, "source": "stub"}

    def rollback(self, vm: VMInfo, snapshot_id: str) -> bool:
        print(f"  [AWS-STUB] Rolling back {vm.vm_id} to {snapshot_id}")
        return True

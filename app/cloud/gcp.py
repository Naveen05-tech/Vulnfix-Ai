"""GCP cloud provider adapter (stub — Phase 5 will fully implement this)."""

from __future__ import annotations

from typing import Any, Optional

from app.cloud.base import CloudProvider, CommandResult, VMInfo


class GCPProvider(CloudProvider):
    """
    GCP adapter using Compute Engine + VM Manager (OS Config API).

    Phase 2 / 5 will wire this up to the google-cloud-compute SDK.
    Right now every method returns realistic-looking stub data so the rest
    of the application can be developed without real GCP credentials.
    """

    def __init__(self, project_id: str = "stub-project", region: str = "us-central1") -> None:
        self.project_id = project_id
        self.region = region
        self._stub_vms: list[VMInfo] = [
            VMInfo(
                vm_id="gcp-vm-stub-001",
                name="ubuntu-gcp-test",
                cloud="gcp",
                region=region,
                status="running",
                os="ubuntu",
                public_ip="34.0.0.1",
                private_ip="10.128.0.10",
                tags={"project": "vulnfix", "env": "lab"},
            )
        ]

    @property
    def cloud_name(self) -> str:
        return "gcp"

    # ------------------------------------------------------------------ #
    # VM discovery
    # ------------------------------------------------------------------ #

    def list_vms(self, tag_filter: Optional[dict[str, str]] = None) -> list[VMInfo]:
        """Return stub GCP VM list.  Phase 5: replace with Compute API call."""
        if tag_filter:
            return [
                vm for vm in self._stub_vms
                if all(vm.tags.get(k) == v for k, v in tag_filter.items())
            ]
        return list(self._stub_vms)

    def get_vm(self, vm_id: str) -> VMInfo:
        """Look up a VM by instance name / ID."""
        for vm in self._stub_vms:
            if vm.vm_id == vm_id:
                return vm
        raise ValueError(f"GCP VM not found: {vm_id}")

    # ------------------------------------------------------------------ #
    # Remote execution
    # ------------------------------------------------------------------ #

    def execute_command(self, vm: VMInfo, command: str) -> CommandResult:
        """
        Stub: simulate OS Config RunPatchJob / gcloud compute ssh.
        Phase 5: use google-cloud-osconfig or OS Login + IAP tunneling.
        """
        print(f"  [GCP-STUB] Would run via OS Config on {vm.vm_id}: {command!r}")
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
        """Stub: simulate GCE persistent disk snapshot."""
        snap_id = f"gcp-snap-stub-{vm.vm_id[-8:]}"
        print(f"  [GCP-STUB] Created disk snapshot {snap_id} for {vm.vm_id}")
        return snap_id

    def delete_snapshot(self, snapshot_id: str) -> None:
        print(f"  [GCP-STUB] Deleted snapshot {snapshot_id}")

    # ------------------------------------------------------------------ #
    # Health & rollback
    # ------------------------------------------------------------------ #

    def get_vm_health(self, vm: VMInfo) -> dict[str, Any]:
        return {"reachable": True, "cpu_ok": True, "disk_ok": True, "source": "stub"}

    def rollback(self, vm: VMInfo, snapshot_id: str) -> bool:
        print(f"  [GCP-STUB] Rolling back {vm.vm_id} to {snapshot_id}")
        return True

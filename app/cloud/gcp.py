"""
GCP cloud provider adapter.

Attempts to use real google-cloud-compute calls when GCP credentials are
configured. Falls back to stub data gracefully when credentials are absent.

Credential priority (Google ADC chain):
  1. GOOGLE_APPLICATION_CREDENTIALS env var (service-account JSON)
  2. gcloud auth application-default login (~/.config/gcloud/…)
  3. Attached service account (when running on GCE/Cloud Run/GKE)

Phase 5 will add: retry logic, pagination, multi-zone support, OS Config
agentless patching via the VM Manager API.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Optional

from app.cloud.base import CloudProvider, CommandResult, VMInfo

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Lazy imports — GCP SDKs are optional until credentials are configured
# ---------------------------------------------------------------------------

def _import_gcp_compute():
    try:
        from google.cloud import compute_v1
        return compute_v1
    except ImportError:
        raise ImportError(
            "google-cloud-compute is not installed. Run: pip install -r requirements.txt"
        )

def _import_gcp_auth():
    try:
        import google.auth
        import google.auth.exceptions
        return google.auth
    except ImportError:
        raise ImportError(
            "google-auth is not installed. Run: pip install -r requirements.txt"
        )


# ---------------------------------------------------------------------------
# Stub data used when credentials are absent
# ---------------------------------------------------------------------------

_STUB_VMS = [
    VMInfo(
        vm_id="ubuntu-gcp-test",
        name="ubuntu-gcp-test",
        cloud="gcp",
        region="us-central1",
        status="running",
        os="ubuntu",
        public_ip=None,
        private_ip="10.128.0.10",
        tags={"project": "vulnfix", "env": "lab"},
        extra={"stub": True, "zone": "us-central1-a"},
    )
]

_STUB_MODE_WARNED = False


def _warn_stub_mode(reason: str) -> None:
    global _STUB_MODE_WARNED
    if not _STUB_MODE_WARNED:
        logger.warning(
            "GCPProvider: falling back to STUB mode. Reason: %s\n"
            "  → Run 'gcloud auth application-default login' or set "
            "GOOGLE_APPLICATION_CREDENTIALS to use real GCE.",
            reason,
        )
        _STUB_MODE_WARNED = True


# ---------------------------------------------------------------------------
# GCE status → canonical string mapping
# ---------------------------------------------------------------------------

# GCE statuses: PROVISIONING | STAGING | RUNNING | STOPPING | STOPPED |
#               SUSPENDING | SUSPENDED | TERMINATED
_GCE_STATUS_MAP = {
    "RUNNING":      "running",
    "STOPPED":      "stopped",
    "TERMINATED":   "stopped",
    "STAGING":      "pending",
    "PROVISIONING": "pending",
    "STOPPING":     "stopping",
    "SUSPENDING":   "stopping",
    "SUSPENDED":    "stopped",
}


def _gce_instance_to_vminfo(inst: Any, project_id: str, zone: str) -> VMInfo:
    """Convert a GCE Instance protobuf object → VMInfo."""
    labels = dict(inst.labels) if inst.labels else {}

    # Extract IPs from network interfaces
    public_ip = None
    private_ip = None
    for nic in inst.network_interfaces:
        private_ip = nic.network_i_p or private_ip
        for ac in nic.access_configs:
            if ac.nat_i_p:
                public_ip = ac.nat_i_p

    # Detect OS from disk source image name
    os_name = "ubuntu"
    if inst.disks:
        src = getattr(inst.disks[0].initialize_params, "source_image", "") or ""
        if "windows" in src.lower():
            os_name = "windows"
        elif "debian" in src.lower():
            os_name = "debian"
        elif "centos" in src.lower():
            os_name = "centos"
        elif "rhel" in src.lower():
            os_name = "rhel"

    raw_status = inst.status or "UNKNOWN"
    status = _GCE_STATUS_MAP.get(raw_status.upper(), raw_status.lower())

    return VMInfo(
        vm_id=inst.name,
        name=inst.name,
        cloud="gcp",
        region=zone.rsplit("-", 1)[0],   # us-central1-a → us-central1
        status=status,
        os=os_name,
        public_ip=public_ip,
        private_ip=private_ip,
        tags=labels,
        extra={
            "zone":         zone,
            "project_id":   project_id,
            "machine_type": inst.machine_type.split("/")[-1] if inst.machine_type else "",
            "gce_id":       str(inst.id),
            "raw_status":   raw_status,
        },
    )


# ---------------------------------------------------------------------------
# GCPProvider
# ---------------------------------------------------------------------------

class GCPProvider(CloudProvider):
    """
    GCP adapter using Compute Engine + OS Config API.

    Tries real SDK calls first; silently falls back to stub data if
    credentials are not configured so local development is unaffected.
    """

    def __init__(
        self,
        project_id: str = "",
        zone: str = "us-central1-a",
    ) -> None:
        self.project_id = project_id or os.getenv("GCP_PROJECT_ID", "stub-project")
        self.zone = zone or os.getenv("GCP_ZONE", "us-central1-a")
        self.region = self.zone.rsplit("-", 1)[0]

        self._instances_client = None
        self._snapshots_client  = None
        self._creds_ok: Optional[bool] = None

    # ------------------------------------------------------------------ #
    # Internal: lazy credential check
    # ------------------------------------------------------------------ #

    def _ensure_clients(self) -> bool:
        """
        Lazily initialise GCP clients and verify credentials.

        Returns True if real GCP calls can be made, False for stub mode.
        """
        if self._creds_ok is not None:
            return self._creds_ok

        try:
            compute_v1 = _import_gcp_compute()
            google_auth = _import_gcp_auth()

            # Verify ADC credentials exist
            google_auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])

            self._instances_client = compute_v1.InstancesClient()
            self._snapshots_client  = compute_v1.SnapshotsClient()

            if self.project_id == "stub-project":
                _warn_stub_mode("GCP_PROJECT_ID not set in .env — using stub data")
                self._creds_ok = False
            else:
                # Quick check: list instances (up to 1) to confirm API access
                req = compute_v1.ListInstancesRequest(
                    project=self.project_id, zone=self.zone, max_results=1
                )
                self._instances_client.list(request=req)
                self._creds_ok = True
                logger.info("GCPProvider: credentials verified — using real Compute Engine.")

        except ImportError as exc:
            _warn_stub_mode(str(exc))
            self._creds_ok = False

        except Exception as exc:
            _warn_stub_mode(type(exc).__name__ + ": " + str(exc))
            self._creds_ok = False

        return self._creds_ok

    # ------------------------------------------------------------------ #
    # CloudProvider interface
    # ------------------------------------------------------------------ #

    @property
    def cloud_name(self) -> str:
        return "gcp"

    # --- VM discovery ---

    def list_vms(self, tag_filter: Optional[dict[str, str]] = None) -> list[VMInfo]:
        """List GCE instances in the configured zone, filtered by labels."""
        if not self._ensure_clients():
            vms = list(_STUB_VMS)
            if tag_filter:
                vms = [v for v in vms if all(v.tags.get(k) == val for k, val in tag_filter.items())]
            return vms

        try:
            compute_v1 = _import_gcp_compute()

            # Build label filter string: "labels.project=vulnfix AND labels.env=lab"
            label_filter = "labels.project=vulnfix"
            if tag_filter:
                parts = [f"labels.{k}={v}" for k, v in tag_filter.items()]
                label_filter = " AND ".join(parts)

            req = compute_v1.ListInstancesRequest(
                project=self.project_id,
                zone=self.zone,
                filter=label_filter,
            )
            vms = []
            for inst in self._instances_client.list(request=req):
                vms.append(_gce_instance_to_vminfo(inst, self.project_id, self.zone))
            return vms

        except Exception as exc:
            logger.error("GCPProvider.list_vms failed: %s — returning stub data", exc)
            return list(_STUB_VMS)

    def get_vm(self, vm_id: str) -> VMInfo:
        """Retrieve a single GCE instance by name."""
        if not self._ensure_clients():
            for vm in _STUB_VMS:
                if vm.vm_id == vm_id:
                    return vm
            raise ValueError(f"GCP stub VM not found: {vm_id}")

        try:
            inst = self._instances_client.get(
                project=self.project_id, zone=self.zone, instance=vm_id
            )
            return _gce_instance_to_vminfo(inst, self.project_id, self.zone)
        except Exception as exc:
            raise ValueError(f"GCPProvider.get_vm({vm_id}) failed: {exc}") from exc

    # --- Remote execution ---

    def execute_command(self, vm: VMInfo, command: str) -> CommandResult:
        """
        Run *command* on the GCE instance.

        Phase 2 (stub): logs intent, returns fake output.
        Phase 5: uses OS Config RunCommand API or IAP + OS Login SSH.

        The OS Config approach requires the VM to have the OS Config agent
        running (pre-installed on Ubuntu 22.04 GCE images).
        """
        if not self._ensure_clients():
            logger.debug("GCPProvider: stub execute_command(%s)", command)
            return CommandResult(
                exit_code=0,
                stdout="(stub — no real command executed)",
                stderr="",
                command=command,
            )

        # Phase 5: implement via google-cloud-os-config RunCommand
        logger.info(
            "GCPProvider.execute_command: Phase 5 will implement OS Config "
            "RunCommand on %s. Returning stub for now.", vm.vm_id
        )
        return CommandResult(
            exit_code=0,
            stdout="(Phase 5: OS Config RunCommand not yet implemented)",
            stderr="",
            command=command,
        )

    # --- Backup / snapshot ---

    def create_snapshot(
        self,
        vm: VMInfo,
        description: str = "",
        tags: Optional[dict[str, str]] = None,
    ) -> str:
        """Create a persistent disk snapshot of the VM's boot disk."""
        if not self._ensure_clients():
            snap_id = f"gcp-snap-stub-{vm.vm_id[-8:]}"
            logger.debug("GCPProvider: stub create_snapshot -> %s", snap_id)
            return snap_id

        try:
            compute_v1 = _import_gcp_compute()
            import time

            snapshot_name = f"vulnfix-{vm.vm_id}-{int(time.time())}"
            disk_name = vm.vm_id   # Boot disk has the same name as the instance by convention

            snapshot_resource = compute_v1.Snapshot(
                name=snapshot_name,
                labels={"project": "vulnfix", "source-instance": vm.vm_id[:20]},
            )
            op = self._snapshots_client.insert(
                project=self.project_id,
                snapshot_resource=snapshot_resource,
                source_disk=(
                    f"projects/{self.project_id}/zones/{self.zone}/disks/{disk_name}"
                ),
            )
            op.result()  # blocks until snapshot is ready
            logger.info("GCPProvider: created snapshot %s for %s", snapshot_name, vm.vm_id)
            return snapshot_name

        except Exception as exc:
            logger.error("GCPProvider.create_snapshot failed: %s", exc)
            raise

    def delete_snapshot(self, snapshot_id: str) -> None:
        if not self._ensure_clients():
            logger.debug("GCPProvider: stub delete_snapshot(%s)", snapshot_id)
            return
        try:
            op = self._snapshots_client.delete(
                project=self.project_id, snapshot=snapshot_id
            )
            op.result()
            logger.info("GCPProvider: deleted snapshot %s", snapshot_id)
        except Exception as exc:
            logger.error("GCPProvider.delete_snapshot failed: %s", exc)

    # --- Health & rollback ---

    def get_vm_health(self, vm: VMInfo) -> dict[str, Any]:
        """
        Return a health summary for the VM.

        GCE does not have a direct equivalent of AWS system/instance status
        checks. We use the instance status field as the primary health signal.
        Cloud Monitoring uptime checks are the Phase 9 enhancement.
        """
        if not self._ensure_clients():
            return {"reachable": True, "cpu_ok": True, "disk_ok": True, "source": "stub"}

        try:
            inst = self._instances_client.get(
                project=self.project_id, zone=self.zone, instance=vm.vm_id
            )
            raw_status = inst.status or "UNKNOWN"
            running = raw_status.upper() == "RUNNING"
            return {
                "reachable": running,
                "cpu_ok":    running,
                "disk_ok":   running,
                "source":    "gcp",
                "gce_status": raw_status,
            }
        except Exception as exc:
            logger.error("GCPProvider.get_vm_health failed: %s", exc)
            return {"reachable": False, "cpu_ok": False, "disk_ok": False,
                    "source": "gcp", "error": str(exc)}

    def rollback(self, vm: VMInfo, snapshot_id: str) -> bool:
        """Restore VM to snapshot state. Phase 8 implementation."""
        logger.info(
            "GCPProvider.rollback: Phase 8 will restore %s to %s", vm.vm_id, snapshot_id
        )
        return False  # Not yet implemented

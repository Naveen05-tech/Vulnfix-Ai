"""
Abstract Cloud Provider interface.

Every cloud adapter (AWS, GCP, Azure, …) must subclass CloudProvider and
implement all abstract methods. This keeps the rest of the application
completely cloud-agnostic.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class VMInfo:
    """Lightweight representation of a virtual machine instance."""

    vm_id: str
    name: str
    cloud: str
    region: str
    status: str          # e.g. "running", "stopped"
    os: str              # e.g. "ubuntu", "debian"
    public_ip: Optional[str] = None
    private_ip: Optional[str] = None
    tags: dict[str, str] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)

    def __str__(self) -> str:
        return (
            f"[{self.cloud.upper()}] {self.name} ({self.vm_id}) "
            f"— {self.status} | {self.os} | {self.region}"
        )


@dataclass
class CommandResult:
    """Result of a remote command execution on a VM."""

    exit_code: int
    stdout: str
    stderr: str
    command: str

    @property
    def succeeded(self) -> bool:
        return self.exit_code == 0

    def __str__(self) -> str:
        status = "OK" if self.succeeded else f"FAILED (exit {self.exit_code})"
        return f"[{status}] $ {self.command}\n{self.stdout or self.stderr}"


class CloudProvider(ABC):
    """
    Common interface for all cloud provider adapters.

    Phase 5 will flesh out the concrete implementations. For now, the stubs
    (aws.py / gcp.py) satisfy this interface so the rest of the app can
    import and call them without breaking.
    """

    # ------------------------------------------------------------------ #
    # VM discovery
    # ------------------------------------------------------------------ #

    @abstractmethod
    def list_vms(self, tag_filter: Optional[dict[str, str]] = None) -> list[VMInfo]:
        """
        Return all VMs visible to this provider, optionally filtered by tags.

        Args:
            tag_filter: Key/value pairs a VM must have to be included.

        Returns:
            List of VMInfo objects.
        """

    @abstractmethod
    def get_vm(self, vm_id: str) -> VMInfo:
        """
        Retrieve details for a single VM by its provider-specific ID.

        Raises:
            ValueError: If the VM cannot be found.
        """

    # ------------------------------------------------------------------ #
    # Remote execution
    # ------------------------------------------------------------------ #

    @abstractmethod
    def execute_command(self, vm: VMInfo, command: str) -> CommandResult:
        """
        Run *command* on the target VM and return the result.

        The command must be a pre-approved string from the remediation
        allowlist — never a raw LLM-generated shell string.

        Args:
            vm:      Target VMInfo.
            command: Shell command to execute.

        Returns:
            CommandResult with exit code, stdout, stderr.
        """

    # ------------------------------------------------------------------ #
    # Backup / snapshot
    # ------------------------------------------------------------------ #

    @abstractmethod
    def create_snapshot(
        self,
        vm: VMInfo,
        description: str = "",
        tags: Optional[dict[str, str]] = None,
    ) -> str:
        """
        Create an OS-disk snapshot/image before applying a fix.

        Args:
            vm:          Target VMInfo.
            description: Human-readable label for the snapshot.
            tags:        Key/value metadata tags (provider-specific).

        Returns:
            Snapshot identifier (provider-specific string).
        """

    @abstractmethod
    def delete_snapshot(self, snapshot_id: str) -> None:
        """Remove a snapshot once it is no longer needed."""

    # ------------------------------------------------------------------ #
    # Health & rollback
    # ------------------------------------------------------------------ #

    @abstractmethod
    def get_vm_health(self, vm: VMInfo) -> dict[str, Any]:
        """
        Return a health summary for the VM.

        Minimum expected keys:
            reachable (bool), cpu_ok (bool), disk_ok (bool)
        """

    @abstractmethod
    def rollback(self, vm: VMInfo, snapshot_id: str) -> bool:
        """
        Restore the VM to the state captured in *snapshot_id*.

        Returns:
            True if the rollback succeeded, False otherwise.
        """

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    @property
    @abstractmethod
    def cloud_name(self) -> str:
        """Short lowercase name for this provider, e.g. 'aws' or 'gcp'."""

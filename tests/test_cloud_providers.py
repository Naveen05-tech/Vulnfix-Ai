"""
Phase 2 tests — cloud provider adapters (mocked SDKs).

These tests verify that:
  1. The adapters correctly map cloud API responses → VMInfo objects
  2. Stub fallback is triggered correctly when credentials are absent
  3. The GCE status mapping works for all known statuses

Run with:
    pytest tests/test_cloud_providers.py -v
"""

from __future__ import annotations

import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from app.cloud.base import VMInfo, CommandResult
from app.models.vulnerability import Cloud


# ===========================================================================
# Shared helpers / fixtures
# ===========================================================================

def _make_ec2_instance(
    instance_id="i-0abc123",
    state_name="running",
    public_ip="54.1.2.3",
    private_ip="10.0.0.5",
    instance_type="t3.micro",
    tags=None,
    platform="",
) -> dict:
    """Build a minimal EC2 instance dict as returned by describe_instances."""
    if tags is None:
        tags = [
            {"Key": "Name",    "Value": "ubuntu-aws-test"},
            {"Key": "Project", "Value": "VulnFix"},
            {"Key": "Env",     "Value": "lab"},
        ]
    return {
        "InstanceId":       instance_id,
        "State":            {"Name": state_name, "Code": 16},
        "PublicIpAddress":  public_ip,
        "PrivateIpAddress": private_ip,
        "InstanceType":     instance_type,
        "Platform":         platform,
        "RootDeviceName":   "/dev/xvda",
        "ImageId":          "ami-0abc123",
        "SubnetId":         "subnet-abc",
        "VpcId":            "vpc-abc",
        "LaunchTime":       "2026-01-01T00:00:00+00:00",
        "BlockDeviceMappings": [
            {"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": "vol-abc123"}}
        ],
        "Tags": tags,
    }


# ===========================================================================
# AWS adapter — unit tests with mocked boto3
# ===========================================================================

class TestAWSProvider:

    def _make_provider_with_mock_ec2(self, instances: list[dict]):
        """Return an AWSProvider whose EC2 client is a pre-configured mock."""
        from app.cloud.aws import AWSProvider

        mock_ec2 = MagicMock()
        mock_ssm = MagicMock()
        mock_iam = MagicMock()

        mock_ec2.describe_instances.return_value = {
            "Reservations": [{"Instances": instances}]
        }

        provider = AWSProvider(region="us-east-1")
        provider._ec2 = mock_ec2
        provider._ssm = mock_ssm
        provider._iam = mock_iam
        provider._creds_ok = True  # bypass credential check
        return provider, mock_ec2, mock_ssm

    # --- list_vms ---

    def test_list_vms_returns_vminfo_objects(self):
        inst = _make_ec2_instance()
        provider, mock_ec2, _ = self._make_provider_with_mock_ec2([inst])
        vms = provider.list_vms()
        assert len(vms) == 1
        assert isinstance(vms[0], VMInfo)

    def test_list_vms_maps_instance_id(self):
        inst = _make_ec2_instance(instance_id="i-0deadbeef")
        provider, _, _ = self._make_provider_with_mock_ec2([inst])
        vms = provider.list_vms()
        assert vms[0].vm_id == "i-0deadbeef"

    def test_list_vms_maps_state_to_status(self):
        inst = _make_ec2_instance(state_name="stopped")
        provider, _, _ = self._make_provider_with_mock_ec2([inst])
        vms = provider.list_vms()
        assert vms[0].status == "stopped"

    def test_list_vms_maps_cloud_to_aws(self):
        inst = _make_ec2_instance()
        provider, _, _ = self._make_provider_with_mock_ec2([inst])
        vms = provider.list_vms()
        assert vms[0].cloud == "aws"

    def test_list_vms_extracts_tags_as_dict(self):
        inst = _make_ec2_instance()
        provider, _, _ = self._make_provider_with_mock_ec2([inst])
        vms = provider.list_vms()
        assert vms[0].tags["Project"] == "VulnFix"
        assert vms[0].name == "ubuntu-aws-test"

    def test_list_vms_detects_windows_platform(self):
        inst = _make_ec2_instance(platform="windows")
        provider, _, _ = self._make_provider_with_mock_ec2([inst])
        vms = provider.list_vms()
        assert vms[0].os == "windows"

    def test_list_vms_defaults_to_ubuntu_for_linux(self):
        inst = _make_ec2_instance(platform="")
        provider, _, _ = self._make_provider_with_mock_ec2([inst])
        vms = provider.list_vms()
        assert vms[0].os == "ubuntu"

    def test_list_vms_maps_ips(self):
        inst = _make_ec2_instance(public_ip="1.2.3.4", private_ip="10.0.0.99")
        provider, _, _ = self._make_provider_with_mock_ec2([inst])
        vms = provider.list_vms()
        assert vms[0].public_ip  == "1.2.3.4"
        assert vms[0].private_ip == "10.0.0.99"

    def test_list_vms_flattens_multiple_reservations(self):
        from app.cloud.aws import AWSProvider

        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {"Instances": [_make_ec2_instance("i-0aaa")]},
                {"Instances": [_make_ec2_instance("i-0bbb")]},
            ]
        }
        provider = AWSProvider(region="us-east-1")
        provider._ec2 = mock_ec2
        provider._ssm = MagicMock()
        provider._iam = MagicMock()
        provider._creds_ok = True

        vms = provider.list_vms()
        assert len(vms) == 2
        vm_ids = {v.vm_id for v in vms}
        assert vm_ids == {"i-0aaa", "i-0bbb"}

    # --- stub fallback ---

    def test_stub_mode_when_no_credentials(self):
        """Provider should return stub VMs without raising when boto3 has no creds."""
        from app.cloud.aws import AWSProvider, _STUB_VMS

        with patch("app.cloud.aws._import_boto3") as mock_import:
            mock_boto3 = MagicMock()
            mock_ec2   = MagicMock()
            mock_ec2.describe_instances.side_effect = Exception("NoCredentialsError")
            mock_boto3.client.return_value = mock_ec2
            mock_import.return_value = (mock_boto3, MagicMock())

            provider = AWSProvider()
            provider._creds_ok = None   # force re-check

            vms = provider.list_vms()
            assert len(vms) == len(_STUB_VMS)
            assert vms[0].extra.get("stub") is True

    # --- get_vm_health ---

    def test_get_vm_health_returns_ok_for_running_instance(self):
        from app.cloud.aws import AWSProvider

        mock_ec2 = MagicMock()
        mock_ec2.describe_instance_status.return_value = {
            "InstanceStatuses": [{
                "InstanceState":  {"Name": "running"},
                "SystemStatus":   {"Status": "ok"},
                "InstanceStatus": {"Status": "ok"},
            }]
        }
        provider = AWSProvider()
        provider._ec2 = mock_ec2
        provider._creds_ok = True

        health = provider.get_vm_health(VMInfo(
            vm_id="i-0abc", name="test", cloud="aws",
            region="us-east-1", status="running", os="ubuntu",
        ))
        assert health["reachable"] is True
        assert health["cpu_ok"]    is True
        assert health["disk_ok"]   is True
        assert health["source"]    == "aws"

    def test_get_vm_health_returns_false_for_impaired(self):
        from app.cloud.aws import AWSProvider

        mock_ec2 = MagicMock()
        mock_ec2.describe_instance_status.return_value = {
            "InstanceStatuses": [{
                "InstanceState":  {"Name": "running"},
                "SystemStatus":   {"Status": "impaired"},
                "InstanceStatus": {"Status": "impaired"},
            }]
        }
        provider = AWSProvider()
        provider._ec2 = mock_ec2
        provider._creds_ok = True

        health = provider.get_vm_health(VMInfo(
            vm_id="i-0abc", name="test", cloud="aws",
            region="us-east-1", status="running", os="ubuntu",
        ))
        assert health["cpu_ok"]  is False
        assert health["disk_ok"] is False

    # --- execute_command ---

    def test_execute_command_returns_stub_when_no_creds(self):
        from app.cloud.aws import AWSProvider

        provider = AWSProvider()
        provider._creds_ok = False

        result = provider.execute_command(
            VMInfo(vm_id="i-0abc", name="test", cloud="aws",
                   region="us-east-1", status="running", os="ubuntu"),
            "echo hello",
        )
        assert isinstance(result, CommandResult)
        assert result.exit_code == 0
        assert "stub" in result.stdout.lower()

    # --- cloud_name ---

    def test_cloud_name_is_aws(self):
        from app.cloud.aws import AWSProvider
        assert AWSProvider().cloud_name == "aws"


# ===========================================================================
# GCP adapter — unit tests with mocked google-cloud-compute
# ===========================================================================

def _make_gce_instance(
    name="ubuntu-gcp-test",
    status="RUNNING",
    private_ip="10.128.0.10",
    public_ip=None,
    machine_type="zones/us-central1-a/machineTypes/e2-micro",
    labels=None,
) -> MagicMock:
    """Build a minimal GCE Instance mock object."""
    inst = MagicMock()
    inst.name        = name
    inst.status      = status
    inst.id          = 123456789
    inst.machine_type = machine_type
    inst.labels      = labels or {"project": "vulnfix", "env": "lab"}

    # Network interface
    nic = MagicMock()
    nic.network_i_p = private_ip
    ac = MagicMock()
    ac.nat_i_p = public_ip
    nic.access_configs = [ac] if public_ip else []
    inst.network_interfaces = [nic]

    # Boot disk
    disk = MagicMock()
    disk.initialize_params = MagicMock()
    disk.initialize_params.source_image = "ubuntu-os-cloud/ubuntu-2204"
    inst.disks = [disk]

    return inst


class TestGCPProvider:

    def _make_provider(self):
        from app.cloud.gcp import GCPProvider
        provider = GCPProvider(project_id="test-project", zone="us-central1-a")
        provider._creds_ok = True
        provider._instances_client = MagicMock()
        provider._snapshots_client  = MagicMock()
        return provider

    # --- list_vms ---

    def test_list_vms_returns_vminfo_objects(self):
        provider = self._make_provider()
        provider._instances_client.list.return_value = [_make_gce_instance()]
        vms = provider.list_vms()
        assert len(vms) == 1
        assert isinstance(vms[0], VMInfo)

    def test_list_vms_maps_name_to_vm_id(self):
        provider = self._make_provider()
        provider._instances_client.list.return_value = [_make_gce_instance(name="my-vm")]
        vms = provider.list_vms()
        assert vms[0].vm_id == "my-vm"

    def test_list_vms_maps_cloud_to_gcp(self):
        provider = self._make_provider()
        provider._instances_client.list.return_value = [_make_gce_instance()]
        vms = provider.list_vms()
        assert vms[0].cloud == "gcp"

    def test_list_vms_maps_private_ip(self):
        provider = self._make_provider()
        provider._instances_client.list.return_value = [
            _make_gce_instance(private_ip="10.0.0.42")
        ]
        vms = provider.list_vms()
        assert vms[0].private_ip == "10.0.0.42"

    def test_list_vms_no_public_ip_when_absent(self):
        provider = self._make_provider()
        provider._instances_client.list.return_value = [
            _make_gce_instance(public_ip=None)
        ]
        vms = provider.list_vms()
        assert vms[0].public_ip is None

    def test_list_vms_extracts_labels(self):
        provider = self._make_provider()
        provider._instances_client.list.return_value = [
            _make_gce_instance(labels={"project": "vulnfix", "env": "lab"})
        ]
        vms = provider.list_vms()
        assert vms[0].tags["project"] == "vulnfix"

    # --- GCE status mapping ---

    @pytest.mark.parametrize("gce_status,expected", [
        ("RUNNING",      "running"),
        ("STOPPED",      "stopped"),
        ("TERMINATED",   "stopped"),
        ("STAGING",      "pending"),
        ("PROVISIONING", "pending"),
        ("STOPPING",     "stopping"),
        ("SUSPENDING",   "stopping"),
        ("SUSPENDED",    "stopped"),
    ])
    def test_status_mapping(self, gce_status: str, expected: str):
        provider = self._make_provider()
        provider._instances_client.list.return_value = [
            _make_gce_instance(status=gce_status)
        ]
        vms = provider.list_vms()
        assert vms[0].status == expected

    # --- stub fallback ---

    def test_stub_mode_when_no_credentials(self):
        from app.cloud.gcp import GCPProvider, _STUB_VMS

        with patch("app.cloud.gcp._import_gcp_auth") as mock_auth_import:
            mock_auth = MagicMock()
            mock_auth.default.side_effect = Exception("DefaultCredentialsError")
            mock_auth_import.return_value = mock_auth

            provider = GCPProvider(project_id="test", zone="us-central1-a")
            provider._creds_ok = None

            vms = provider.list_vms()
            assert len(vms) == len(_STUB_VMS)
            assert vms[0].extra.get("stub") is True

    # --- get_vm_health ---

    def test_get_vm_health_running(self):
        provider = self._make_provider()
        mock_inst = MagicMock()
        mock_inst.status = "RUNNING"
        provider._instances_client.get.return_value = mock_inst

        health = provider.get_vm_health(VMInfo(
            vm_id="ubuntu-gcp-test", name="ubuntu-gcp-test",
            cloud="gcp", region="us-central1", status="running", os="ubuntu",
        ))
        assert health["reachable"] is True
        assert health["gce_status"] == "RUNNING"

    def test_get_vm_health_stopped(self):
        provider = self._make_provider()
        mock_inst = MagicMock()
        mock_inst.status = "STOPPED"
        provider._instances_client.get.return_value = mock_inst

        health = provider.get_vm_health(VMInfo(
            vm_id="ubuntu-gcp-test", name="ubuntu-gcp-test",
            cloud="gcp", region="us-central1", status="stopped", os="ubuntu",
        ))
        assert health["reachable"] is False

    # --- cloud_name ---

    def test_cloud_name_is_gcp(self):
        from app.cloud.gcp import GCPProvider
        assert GCPProvider().cloud_name == "gcp"

    # --- execute_command ---

    def test_execute_command_returns_commandresult(self):
        provider = self._make_provider()
        result = provider.execute_command(
            VMInfo(vm_id="ubuntu-gcp-test", name="test", cloud="gcp",
                   region="us-central1", status="running", os="ubuntu"),
            "apt list --installed",
        )
        assert isinstance(result, CommandResult)

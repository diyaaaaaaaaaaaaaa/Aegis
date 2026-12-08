"""Milestone 5 collectors (R13, R16): real-only calls, with botocore Stubber (no network)."""

from types import SimpleNamespace

import boto3
import pytest
from botocore.stub import Stubber

from aegis.discovery import collect

KEY = b"k" * 32
ACCT = "999988887777"
REGION = "ap-south-1"


class FakeClients:
    """Same surface as aws.clients.Clients: .target and .get(service)."""

    def __init__(self, kind: str):
        self.target = SimpleNamespace(kind=kind, region=REGION)
        self._session = boto3.session.Session(
            aws_access_key_id="x", aws_secret_access_key="x", region_name=REGION
        )
        self._clients: dict = {}
        self.stubs: dict = {}

    def get(self, service):
        if service not in self._clients:
            self._clients[service] = self._session.client(service)
            self.stubs[service] = Stubber(self._clients[service])
            self.stubs[service].activate()
        return self._clients[service]

    def stub(self, service):
        self.get(service)
        return self.stubs[service]

    def done(self):
        for s in self.stubs.values():
            s.assert_no_pending_responses()


@pytest.fixture(params=["real", "emulator"])
def kind(request):
    return request.param


def test_ssm_managed_instances_only_on_real(kind):
    c = FakeClients(kind)
    s = c.stub("ssm")
    s.add_response("describe_parameters", {"Parameters": []})
    if kind == "real":
        s.add_response(
            "describe_instance_information",
            {
                "InstanceInformationList": [
                    {"InstanceId": "i-1", "PingStatus": "Online", "ResourceType": "EC2Instance"},
                    {"InstanceId": "mi-2", "PingStatus": "Online", "ResourceType": "ManagedInstance"},
                ]
            },
        )
    out = collect.collect_ssm(c, KEY)
    c.done()
    if kind == "real":
        assert out["managed_instances"] == [{"instance_id": "i-1", "ping_status": "Online"}]
    else:
        assert "managed_instances" not in out


def test_lambda_url_auth_types_only_on_real(kind):
    c = FakeClients(kind)
    s = c.stub("lambda")
    arn = f"arn:aws:lambda:{REGION}:{ACCT}:function:aegis-lab-app-fn"
    s.add_response(
        "list_functions",
        {
            "Functions": [
                {"FunctionArn": arn, "FunctionName": "aegis-lab-app-fn", "Role": "arn:aws:iam::1:role/r"}
            ]
        },
    )
    if kind == "real":
        s.add_response(
            "list_function_url_configs",
            {
                "FunctionUrlConfigs": [
                    {
                        "FunctionUrl": "https://example.lambda-url.ap-south-1.on.aws/",
                        "FunctionArn": arn,
                        "AuthType": "NONE",
                        "CreationTime": "2026-12-01T00:00:00Z",
                        "LastModifiedTime": "2026-12-01T00:00:00Z",
                    }
                ]
            },
        )
    s.add_response("list_tags", {"Tags": {}})
    [f] = collect.collect_lambda(c, KEY)["functions"]
    c.done()
    if kind == "real":
        assert f["url_auth_types"] == ["NONE"]
        assert "lambda-url" not in str(f)  # the URL itself is not kept
    else:
        assert "url_auth_types" not in f


def test_s3_policy_status_only_on_real(kind):
    c = FakeClients(kind)
    s = c.stub("s3")
    s.add_response("list_buckets", {"Buckets": [{"Name": "aegis-lab-data-x"}]})
    s.add_response("get_bucket_policy", {"Policy": '{"Version": "2012-10-17", "Statement": []}'})
    s.add_response("get_bucket_acl", {"Grants": []})
    s.add_client_error("get_bucket_ownership_controls", service_error_code="OwnershipControlsNotFoundError")
    s.add_client_error("get_public_access_block", service_error_code="NoSuchPublicAccessBlockConfiguration")
    s.add_client_error("get_bucket_tagging", service_error_code="NoSuchTagSet")
    s.add_response("list_objects_v2", {"Contents": []})
    if kind == "real":
        s.add_response("get_bucket_policy_status", {"PolicyStatus": {"IsPublic": False}})
    [b] = collect.collect_s3(c, KEY, None)["buckets"]
    c.done()
    if kind == "real":
        assert b["policy_is_public"] is False
    else:
        assert "policy_is_public" not in b


def test_s3_policy_status_none_without_a_policy():
    c = FakeClients("real")
    s = c.stub("s3")
    s.add_response("list_buckets", {"Buckets": [{"Name": "b"}]})
    s.add_client_error("get_bucket_policy", service_error_code="NoSuchBucketPolicy")
    s.add_response("get_bucket_acl", {"Grants": []})
    s.add_client_error("get_bucket_ownership_controls", service_error_code="OwnershipControlsNotFoundError")
    s.add_client_error("get_public_access_block", service_error_code="NoSuchPublicAccessBlockConfiguration")
    s.add_client_error("get_bucket_tagging", service_error_code="NoSuchTagSet")
    s.add_response("list_objects_v2", {"Contents": []})
    s.add_client_error("get_bucket_policy_status", service_error_code="NoSuchBucketPolicy")
    [b] = collect.collect_s3(c, KEY, None)["buckets"]
    assert b["policy_is_public"] is None


def _ec2_empty(s, instances):
    s.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
    s.add_response("describe_instances", {"Reservations": [{"Instances": instances}]})
    for _ in instances:
        s.add_response("describe_instance_attribute", {"UserData": {}})
    s.add_response("describe_security_groups", {"SecurityGroups": []})
    s.add_response("describe_vpcs", {"Vpcs": []})
    s.add_response("describe_subnets", {"Subnets": []})
    s.add_response("describe_route_tables", {"RouteTables": []})
    s.add_response("describe_internet_gateways", {"InternetGateways": []})
    s.add_response("describe_network_acls", {"NetworkAcls": []})


@pytest.mark.parametrize(("key_name", "expected"), [("my-laptop-key", True), (None, False)])
def test_has_key_pair_is_a_boolean_only(key_name, expected):
    c = FakeClients("real")
    inst = {"InstanceId": "i-1", "State": {"Name": "running"}}
    if key_name:
        inst["KeyName"] = key_name
    _ec2_empty(c.stub("ec2"), [inst])
    [i] = collect.collect_ec2(c, KEY, ACCT, REGION)["instances"]
    assert i["has_key_pair"] is expected
    assert "my-laptop-key" not in str(i)

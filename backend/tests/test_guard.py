import botocore.session
import pytest
from botocore.exceptions import EndpointConnectionError

from aegis.aws import guard
from aegis.aws.clients import Clients, TargetError, get_target

# Port 1 on 127.0.0.1: nothing listens there, so a call that gets past the
# guard fails with a connection error, which proves where it was stopped.
CLOSED = "http://127.0.0.1:1"


@pytest.fixture
def clients():
    return Clients(get_target("emulator", CLOSED))


def test_allow_list_has_exactly_32_calls():
    assert len(guard.ALLOWED_CALLS) == 32


def test_every_allowed_call_exists_in_botocore():
    session = botocore.session.get_session()
    for service, op in sorted(guard.ALLOWED_CALLS):
        model = session.get_service_model(service)
        assert op in model.operation_names, f"{service}:{op} is not a real operation"


@pytest.mark.parametrize(
    ("service", "method", "kwargs"),
    [
        ("iam", "create_user", {"UserName": "x"}),
        (
            "iam",
            "attach_user_policy",
            {"UserName": "x", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        ),
        ("s3", "put_object", {"Bucket": "bkt", "Key": "k", "Body": b"x"}),
        ("s3", "delete_bucket", {"Bucket": "bkt"}),
        ("ec2", "terminate_instances", {"InstanceIds": ["i-123"]}),
        ("lambda", "invoke", {"FunctionName": "f"}),
        ("lambda", "get_function", {"FunctionName": "f"}),
        ("ssm", "send_command", {"DocumentName": "AWS-RunShellScript", "InstanceIds": ["i-1"]}),
        ("sts", "assume_role", {"RoleArn": "arn:aws:iam::1:role/r", "RoleSessionName": "s"}),
        (
            "iam",
            "simulate_principal_policy",
            {"PolicySourceArn": "arn:aws:iam::1:user/u", "ActionNames": ["s3:*"]},
        ),
    ],
)
def test_calls_off_the_list_are_blocked_before_sending(clients, service, method, kwargs):
    with pytest.raises(guard.GuardError):
        getattr(clients.get(service), method)(**kwargs)


def test_allowed_call_passes_the_guard(clients):
    # Reaches the network layer (and fails there): the guard let it through.
    with pytest.raises(EndpointConnectionError):
        clients.get("sts").get_caller_identity()


def test_get_parameter_with_decryption_is_blocked(clients):
    with pytest.raises(guard.GuardError):
        clients.get("ssm").get_parameter(Name="/x", WithDecryption=True)


def test_get_parameter_without_decryption_passes_the_guard(clients):
    with pytest.raises(EndpointConnectionError):
        clients.get("ssm").get_parameter(Name="/x", WithDecryption=False)


def test_describe_instance_attribute_only_for_user_data(clients):
    with pytest.raises(guard.GuardError):
        clients.get("ec2").describe_instance_attribute(InstanceId="i-1", Attribute="instanceType")


def test_every_client_is_guarded(clients):
    for service in ("sts", "iam", "lambda", "ec2", "s3", "s3control", "ssm", "cloudtrail"):
        assert getattr(clients.get(service), "_aegis_guarded", False)


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://localhost:5000",
        "https://127.0.0.1:5000",
        "http://10.0.0.1:5000",
        "http://127.0.0.1.evil.example:5000",
    ],
)
def test_non_local_endpoints_are_refused(endpoint):
    with pytest.raises(TargetError):
        get_target("emulator", endpoint)


def test_unknown_target_is_refused():
    with pytest.raises(TargetError):
        get_target("real")


def test_machine_aws_settings_are_ignored(monkeypatch, tmp_path):
    config = tmp_path / "config"
    config.write_text("[default]\nregion = us-east-1\n[profile other]\nregion = eu-west-1\n")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIA" + "ENVFAKE000000000")  # fake; split up
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "env-fake-secret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "env-fake-token")
    monkeypatch.setenv("AWS_PROFILE", "does-not-exist")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(config))
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-2")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://evil.example")
    monkeypatch.setenv("AWS_ENDPOINT_URL_STS", "http://evil.example")

    client = Clients(get_target("emulator", "http://127.0.0.1:5000")).get("sts")
    creds = client._request_signer._credentials
    assert creds.access_key == "test"
    assert creds.secret_key == "test"
    assert creds.token is None
    assert client.meta.region_name == "ap-south-1"
    assert client.meta.endpoint_url == "http://127.0.0.1:5000"


def test_s3control_requests_go_to_the_bare_endpoint(clients):
    with pytest.raises(EndpointConnectionError) as info:
        clients.get("s3control").get_public_access_block(AccountId="123456789012")
    assert "http://127.0.0.1:1/" in str(info.value)
    assert "123456789012.127.0.0.1" not in str(info.value)


class _Req:
    def __init__(self, url):
        self.url = url


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.example/x",
        "http://127.0.0.1:2/x",
        "http://abc.127.0.0.1:1/x",
        "http://123456789012.evil.example:1/x",
    ],
)
def test_requests_to_any_other_host_are_refused(clients, url):
    with pytest.raises(guard.GuardError):
        clients._pin_endpoint(_Req(url))


def test_account_prefix_is_removed_only_for_the_target_host(clients):
    req = _Req("http://123456789012.127.0.0.1:1/v20180820/configuration/publicAccessBlock")
    clients._pin_endpoint(req)
    assert req.url == "http://127.0.0.1:1/v20180820/configuration/publicAccessBlock"

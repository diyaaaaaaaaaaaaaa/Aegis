from aegis.graph import network
from tests import factory as f


def reach(**kwargs):
    snap = f.snapshot()
    f.add_network(snap, **kwargs)
    return network.internet_reach(snap)


def test_reachable_when_every_check_passes():
    [r] = reach()
    assert r.source_cidrs == ["203.0.113.10/32"]
    assert r.conditions == [{"source_cidrs": ["203.0.113.10/32"]}]
    assert r.evidence == {
        "public_ip": True,
        "route_table": "rtb-1",
        "internet_gateway": "igw-1",
        "network_acl": "acl-1",
        "security_groups": ["sg-1"],
    }


def test_open_to_everyone_has_no_source_condition():
    [r] = reach(sg_cidr="0.0.0.0/0")
    assert r.conditions == []


def test_main_route_table_is_used_without_explicit_association():
    [r] = reach(explicit_route_assoc=False)
    assert r.evidence["route_table"] == "rtb-main"


def test_no_public_ip_is_not_reachable():
    assert reach(public_ip=False) == []


def test_no_route_to_internet_gateway_is_not_reachable():
    assert reach(igw_route=False) == []


def test_network_acl_without_inbound_allow_is_not_reachable():
    assert reach(acl_inbound_allow=False) == []


def test_lower_numbered_acl_deny_wins():
    assert reach(acl_deny_first=True) == []


def test_security_group_allowing_only_a_private_range_is_not_internet_reachable():
    assert reach(sg_cidr="10.0.0.0/8") == []
    assert reach(sg_cidr="192.168.1.0/24") == []


def test_documentation_range_counts_as_internet():
    # Our stand-in IP (RFC 5737) represents a real public IP.
    assert reach(sg_cidr="203.0.113.10/32") != []

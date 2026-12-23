"""Check that the AWS template is valid, and that its security and cost rules stay in place."""

import subprocess
from pathlib import Path

import pytest
from cfnlint.decode import cfn_yaml

TEMPLATE = Path(__file__).parent.parent / "template.yml"


@pytest.fixture(scope="module")
def resources():
    return cfn_yaml.load(str(TEMPLATE))["Resources"]


def test_template_is_valid():
    result = subprocess.run(
        ["cfn-lint", "-r", "us-east-1", "-t", TEMPLATE], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_only_cloudfront_can_connect(resources):
    groups = [r for r in resources.values() if r["Type"] == "AWS::EC2::SecurityGroup"]
    assert len(groups) == 1
    (rule,) = groups[0]["Properties"]["SecurityGroupIngress"]
    assert rule["FromPort"] == rule["ToPort"] == 8080
    assert "SourcePrefixListId" in rule
    assert "CidrIp" not in rule and "CidrIpv6" not in rule
    # Rules can also be added outside the group.
    assert not any(r["Type"] == "AWS::EC2::SecurityGroupIngress" for r in resources.values())


def test_server_has_no_ssh_key(resources):
    assert "KeyName" not in resources["Server"]["Properties"]


def test_visitors_must_use_https(resources):
    config = resources["Website"]["Properties"]["DistributionConfig"]
    for behavior in [config["DefaultCacheBehavior"], *config["CacheBehaviors"]]:
        assert behavior["ViewerProtocolPolicy"] == "redirect-to-https"


def test_server_can_read_only_its_own_settings(resources):
    role = resources["ServerRole"]["Properties"]
    # A ready-made policy could quietly allow more.
    assert "ManagedPolicyArns" not in role
    statements = role["Policies"][0]["PolicyDocument"]["Statement"]
    assert {s["Sid"] for s in statements} == {"SessionManager", "OwnSettings"}
    own = next(s for s in statements if s["Sid"] == "OwnSettings")
    assert own["Action"] == "ssm:GetParameter"
    assert own["Resource"]["Fn::Sub"].endswith(":parameter/minisoc/env")
    session = next(s for s in statements if s["Sid"] == "SessionManager")
    assert all("*" not in action for action in session["Action"])
    assert not any("Parameter" in action for action in session["Action"])


def test_containers_cannot_borrow_the_role(resources):
    options = resources["Server"]["Properties"]["MetadataOptions"]
    assert options == {"HttpTokens": "required", "HttpPutResponseHopLimit": 1}


def test_disk_is_encrypted(resources):
    (disk,) = resources["Server"]["Properties"]["BlockDeviceMappings"]
    assert disk["Ebs"]["Encrypted"] is True


def test_server_turns_itself_off(resources):
    server = resources["Server"]["Properties"]
    assert server["InstanceInitiatedShutdownBehavior"] == "stop"
    script = server["UserData"]["Fn::Base64"]["Fn::Sub"]
    commands = [line for line in script.splitlines() if line and not line.startswith("#")]
    assert commands[0] == "shutdown -h +180"


def test_budget_counts_spending_paid_by_credits(resources):
    budget = resources["Budget"]["Properties"]["Budget"]
    assert budget["CostTypes"]["IncludeCredit"] is False


def test_nothing_that_costs_money_while_unused(resources):
    # Anything new must be added here on purpose, after checking its price.
    assert {r["Type"] for r in resources.values()} == {
        "AWS::Budgets::Budget",
        "AWS::CloudFront::Distribution",
        "AWS::CloudFront::VpcOrigin",
        "AWS::EC2::Instance",
        "AWS::EC2::InternetGateway",
        "AWS::EC2::Route",
        "AWS::EC2::RouteTable",
        "AWS::EC2::SecurityGroup",
        "AWS::EC2::Subnet",
        "AWS::EC2::SubnetRouteTableAssociation",
        "AWS::EC2::VPC",
        "AWS::EC2::VPCGatewayAttachment",
        "AWS::IAM::InstanceProfile",
        "AWS::IAM::Role",
    }

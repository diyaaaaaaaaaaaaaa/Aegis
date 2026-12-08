"""R17: nothing identifying survives into text meant for chat."""

import re

import pytest

from aegis.redact import redact, summarize_tofu

ACCT = "999988887777"
KEY_ID = "AKIA" + "ABCDEFGHIJKLMNOP"  # fake, split so no key-shaped literal
SESSION_KEY = "ASIA" + "ABCDEFGHIJKLMNOP"


@pytest.mark.parametrize(
    "text",
    [
        f"account {ACCT}",
        f"arn:aws:iam::{ACCT}:user/aegis-lab-leaked-user",
        f"key {KEY_ID} and {SESSION_KEY}",
        "from 8.8.4.4 and 203.0.113.10/32",
        "https://aegis-lab-data-1234abcd.s3.ap-south-1.amazonaws.com/scripts/deploy.sh",
        "instance i-0123456789abcdef0 in sg-0123abcd",
        "url https://abc123.lambda-url.ap-south-1.on.aws/",
    ],
)
def test_redact_masks_identifiers(text):
    out = redact(text)
    assert ACCT not in out and KEY_ID not in out and SESSION_KEY not in out
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", out)
    assert "amazonaws.com" not in out and "on.aws" not in out
    assert "i-0123456789abcdef0" not in out


def test_redact_keeps_ordinary_text():
    assert (
        redact("Plan: 59 to add, 0 to change, 0 to destroy.") == "Plan: 59 to add, 0 to change, 0 to destroy."
    )


TOFU = f"""
OpenTofu will perform the following actions:

  # module.iam_paths.aws_iam_user.start["sts-assumerole"] will be created
  + resource "aws_iam_user" "start" {{
      + arn = (known after apply)
      + name = "aegis-lab-sts-assumerole-user"
    }}

  # module.compute.aws_instance.app will be created
  + resource "aws_instance" "app" {{
      + ami = "ami-0123456789abcdef0"
    }}

  # module.storage.data.aws_iam_policy_document.public_read_from_ip will be read during apply

Plan: 59 to add, 0 to change, 0 to destroy.
module.compute.aws_instance.app: Creation complete after 13s [id=i-0123456789abcdef0]
\x1b[31m│\x1b[0m Error: creating IAM User (aegis-lab-x): AccessDenied:
\x1b[31m│\x1b[0m   User: arn:aws:sts::{ACCT}:assumed-role/aegis-deployer/s
\x1b[31m│\x1b[0m   is not authorized from 8.8.4.4
Apply complete! Resources: 59 added, 0 changed, 0 destroyed.
"""


def test_summarize_tofu_counts_and_redacts():
    s = summarize_tofu(TOFU)
    assert "will be created: aws_iam_user x1" in s
    assert "will be created: aws_instance x1" in s
    assert "Creation complete: aws_instance x1" in s
    assert "will be read during apply: data.aws_iam_policy_document x1" in s
    assert "Plan: 59 to add" in s and "Apply complete! Resources: 59 added" in s
    assert "Error: creating IAM User" in s
    for bad in (
        ACCT,
        "8.8.4.4",
        "i-0123456789abcdef0",
        "ami-0123456789abcdef0",
        "aegis-lab-sts-assumerole-user",
    ):
        assert bad not in s, bad

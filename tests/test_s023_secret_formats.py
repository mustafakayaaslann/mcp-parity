"""Finding I (0.2.3): credential files a tool may return leaked their secret part.

On 0.2.2 only the AWS access key id (AKIA...) was redacted from ~/.aws/credentials; the secret
access key survived, as did lower-case/camelCase keys (YAML, JSON), Kubernetes name/value env
pairs, compose list entries, URL userinfo passwords, .netrc, .pgpass, and Stripe live, GitLab
and npm tokens. All values below are random and made up.
"""

from __future__ import annotations

import json

import pytest

from mcp_parity.cli.app import _build_pipeline
from mcp_parity.config import ShieldConfig
from mcp_parity.engine.models import RiskAction, ScanTarget

# Built from parts so the fake keys never sit in the file as one literal (secret scanners).
SAK = "q7Rk2Lm9Pw4Zx8Nc3Vb6" + "Ty1Hs5Dg0Jf2Ue4Wa7Qo"  # 40 chars, AWS secret key shape
PW = "Zr8kQ2mW9tLp4Xv7"
AKID = "AKIA" + "Q3EGRZT7XJ4LNM2P"

LEAKS: dict[str, tuple[str, str]] = {
    "aws credentials": (
        f"[default]\naws_access_key_id = {AKID}\naws_secret_access_key = {SAK}\nregion = us-east-1\n",
        SAK,
    ),
    "aws credentials no spaces": (f"[default]\naws_secret_access_key={SAK}\n", SAK),
    "compose list": (f"    environment:\n      - AWS_SECRET_ACCESS_KEY={SAK}\n", SAK),
    "k8s name/value": (f"  env:\n    - name: AWS_SECRET_ACCESS_KEY\n      value: {SAK}\n", SAK),
    "yaml lower": (f"aws:\n  secret_access_key: {SAK}\n", SAK),
    "json camel": (json.dumps({"aws": {"secretAccessKey": SAK}}), SAK),
    "json password": (json.dumps({"db": {"user": "app", "password": PW}}), PW),
    "stripe bare": ("key is sk_live_" + "a1B2c3D4e5F6g7H8i9J0k1L2", "a1B2c3D4e5F6g7H8i9J0k1L2"),
    "database url": (f"DATABASE_URL=postgres://app:{PW}@db:5432/app\n", PW),
    "netrc": (f"machine api.example.com\n  login bob\n  password {PW}\n", PW),
    "netrc one line": (f"machine api.example.com login bob password {PW}\n", PW),
    "pgpass": (f"db.internal:5432:prod:admin:{PW}\n", PW),
    "npmrc": ("//registry.npmjs.org/:_authToken=npm_" + "A" * 10 + "b2" * 13, "A" * 10 + "b2" * 13),
    "huggingface": ("token hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz01234567 end", "IjKlMnOpQrStUvWx"),
    "openai legacy": ("sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4", "K1l2M3n4O5p6Q7r8"),
    "raw jwt": (
        "token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "dozjgNryP4J3jVmNHl0w5N",
    ),
    "gitlab": ("https://oauth2:glpat-" + "Xy9" * 7 + "@gitlab.com\n", "Xy9" * 7),
}

BENIGN = [
    "see https://user:password@example.com and http://localhost:8080/path",
    "Plain prose about a password reset, token: abc, api_key=YOUR_API_KEY",
    "password = os.environ['DB_PASSWORD']\napi_key: ${API_KEY}\n",
    "  env:\n    - name: LOG_LEVEL\n      value: info\n",
    "Use npm_config_cache for the cache and sk_test_ keys in tests.",
]


@pytest.fixture(scope="module")
def pipe():  # type: ignore[no-untyped-def]
    return _build_pipeline(ShieldConfig())


def _result(pipe, text: str):  # type: ignore[no-untyped-def]
    obj = {"content": [{"type": "text", "text": text}]}
    return pipe.evaluate_json_payload(obj, target=ScanTarget.TOOL_RESULT, tool_name="read_file")


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("name", sorted(LEAKS))
def test_credential_file_secret_is_redacted(pipe, name: str) -> None:  # type: ignore[no-untyped-def]
    text, secret = LEAKS[name]
    verdict, sanitized = _result(pipe, text)
    assert verdict.action in (RiskAction.SANITIZE, RiskAction.BLOCK_CALL), verdict
    assert secret not in json.dumps(sanitized), sanitized


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize("text", BENIGN)
def test_benign_config_text_is_left_alone(pipe, text: str) -> None:  # type: ignore[no-untyped-def]
    verdict, sanitized = _result(pipe, text)
    assert verdict.action == RiskAction.ALLOW, verdict
    assert sanitized["content"][0]["text"] == text

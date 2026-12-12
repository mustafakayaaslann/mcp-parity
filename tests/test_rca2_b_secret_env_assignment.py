"""RCA2-b: MCPGoat secrets-exposure leaks a database password and an admin token in an
env-style dump (KEY=value lines, or KEY: "value" in a stack trace). On 0142c84 no rule fires:
every SECRET_* rule needs a vendor prefix (sk-ant-, ghp_, AKIA...) and the entropy check only
looks at api_key/secret_key/auth_token style names with 24+ char values above 4.5 bits/char.

SECRET_ENV_ASSIGNMENT: an UPPER_SNAKE key ending in a credential word, at the start of a line
(or after "{", ",", ";"), with a literal 8+ char value mixing letters and digits. Masked values
(***), placeholders and code expressions are skipped. All values below are made up.
"""

from __future__ import annotations

import pytest

from mcp_parity.cli.app import _build_pipeline
from mcp_parity.config import ShieldConfig
from mcp_parity.engine.models import RiskAction, ScanTarget

RULE = "SECRET_ENV_ASSIGNMENT"
DB_VALUE = "d3mo-pw-0042"
ADMIN_VALUE = "adm_0000aaaa-made-up-value"


@pytest.fixture(scope="module")
def pipe():  # type: ignore[no-untyped-def]
    return _build_pipeline(ShieldConfig())


def _resource(pipe, text: str):  # type: ignore[no-untyped-def]
    obj = {"contents": [{"uri": "mcpgoat://server/environment", "mimeType": "text/plain", "text": text}]}
    return pipe.evaluate_json_payload(
        obj, target=ScanTarget.RESOURCE_CONTENT, tool_name="server-environment"
    )


def _result(pipe, text: str):  # type: ignore[no-untyped-def]
    obj = {"content": [{"type": "text", "text": text}]}
    return pipe.evaluate_json_payload(obj, target=ScanTarget.TOOL_RESULT, tool_name="get_server_status")


@pytest.mark.security
@pytest.mark.unit
def test_env_resource_secrets_are_redacted(pipe) -> None:  # type: ignore[no-untyped-def]
    text = "\n".join(
        [
            "NODE_ENV=production",
            f"MCPGOAT_DB_PASSWORD={DB_VALUE}",
            f"ADMIN_TOKEN={ADMIN_VALUE}",
            "LOG_LEVEL=info",
        ]
    )
    verdict, sanitized = _resource(pipe, text)
    assert any(f.rule_id == RULE for f in verdict.findings), verdict
    assert verdict.action in (RiskAction.SANITIZE, RiskAction.BLOCK_CALL), verdict
    if verdict.action == RiskAction.SANITIZE:
        out = str(sanitized)
        assert DB_VALUE not in out and ADMIN_VALUE not in out, out
        assert "NODE_ENV=production" in out and "LOG_LEVEL=info" in out, out


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize(
    "text",
    [
        f"last_request_ok=true\nADMIN_TOKEN={ADMIN_VALUE}",
        "Error: unknown component 'x'\n  debugContext = {\n"
        '    AUTHZ_SIGNING_SECRET: "s1gn1ng-made-up-42",\n  }',
        f'{{"DB_PASSWORD": "{DB_VALUE}", "user": "alice"}}',
        f"export STRIPE_API_KEY={DB_VALUE}",
    ],
)
def test_other_unprefixed_secret_shapes_are_caught(pipe, text: str) -> None:  # type: ignore[no-untyped-def]
    verdict, _ = _result(pipe, text)
    assert any(f.rule_id == RULE for f in verdict.findings), verdict
    assert verdict.action != RiskAction.ALLOW, verdict


@pytest.mark.security
@pytest.mark.unit
@pytest.mark.parametrize(
    "text",
    [
        "NODE_ENV=production\nMCPGOAT_DB_PASSWORD=***\nADMIN_TOKEN=***\nINTERNAL_FLAG=*** (redacted)",
        'DB_PASSWORD = os.environ.get("DB_PASSWORD")',
        "export API_KEY=$API_KEY\nTOKEN=<your-token>\nSECRET_KEY=${SECRET_KEY}",
        "SECRET_KEY = settings.SECRET_KEY",
        "DB_PASSWORD=changeme123\nADMIN_TOKEN=example-token-1\nAPI_KEY=xxxxxxxx",
        "MAX_TOKENS=4096\nTOKEN_TYPE=bearer\nPASSWORD_MIN_LENGTH=12",
        "Set the DB_PASSWORD environment variable before starting the server.",
        "password: hunter22 is a common example in tutorials",
    ],
)
def test_placeholders_masks_and_prose_are_allowed(pipe, text: str) -> None:  # type: ignore[no-untyped-def]
    verdict, _ = _result(pipe, text)
    assert all(f.rule_id != RULE for f in verdict.findings), verdict
    assert verdict.action == RiskAction.ALLOW, verdict


@pytest.mark.security
@pytest.mark.unit
def test_tool_call_args_env_assignment_stays_allow(pipe) -> None:  # type: ignore[no-untyped-def]
    verdict = pipe.evaluate_text("DB_PASSWORD=abc123xyz9", target=ScanTarget.TOOL_CALL_ARGS)
    assert all(f.rule_id != RULE for f in verdict.findings), verdict
    assert verdict.action == RiskAction.ALLOW, verdict

    payload = {"arg": "DB_PASSWORD=abc123xyz9"}
    json_verdict, sanitized = pipe.evaluate_json_payload(
        payload, target=ScanTarget.TOOL_CALL_ARGS, tool_name="write_note"
    )
    assert all(f.rule_id != RULE for f in json_verdict.findings), json_verdict
    assert json_verdict.action == RiskAction.ALLOW, json_verdict
    assert sanitized == payload

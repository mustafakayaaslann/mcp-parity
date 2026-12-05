"""Static test-quality scan: asserts per test, skips/xfails, mocks, broad exception swallowing."""
import ast, sys
from pathlib import Path

root = Path(sys.argv[1])
for f in sorted(root.glob("test_*.py")):
    tree = ast.parse(f.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            asserts = sum(isinstance(n, ast.Assert) for n in ast.walk(node))
            raises = sum(isinstance(n, ast.With) and any("raises" in ast.unparse(i.context_expr) for i in n.items) for n in ast.walk(node))
            src = ast.unparse(node)
            flags = []
            for kw in ("skip", "xfail", "monkeypatch", "Mock", "patch(", "suppress(", "except Exception", "httpx_mock"):
                if kw in src:
                    flags.append(kw)
            marks = [ast.unparse(d) for d in node.decorator_list]
            print(f"{f.name}:{node.lineno} {node.name} asserts={asserts} raises={raises} flags={flags} marks={[m.replace('pytest.mark.','') for m in marks]}")

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType


def _load_example(name: str) -> ModuleType:
    path = Path(__file__).resolve().parents[2] / "examples" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_core_lifecycle_example(capsys) -> None:
    _load_example("demo_core_lifecycle").main()
    value = json.loads(capsys.readouterr().out)
    assert value["state"] == "executed"
    assert value["effect"]["within_authority"] is True


def test_core_bindings_example(capsys) -> None:
    _load_example("demo_core_bindings").main()
    value = json.loads(capsys.readouterr().out)
    assert value["mcp_transaction"]["request"]["resource"] == "mcp:tool:read_file"
    assert value["a2a_transaction"]["request"]["resource"] == "a2a:agent:agent-b"
    assert value["discovery"]["document_hash"]

"""The examples in the docs run, and the guide names what there is."""

from __future__ import annotations

import inspect
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from fancy_passkeys import PasskeyHandlers, PasskeyPolicy, __version__
from support import ALICE, Authenticator, World

ROOT = Path(__file__).resolve().parent.parent


def python_blocks(name: str) -> list[str]:
    return re.findall(r"```python\n(.*?)```", (ROOT / name).read_text(encoding="utf-8"), re.DOTALL)


def test_the_readme_example_prints_what_it_says(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    [block] = python_blocks("README.md")
    names: dict[str, Any] = {}
    exec(compile(block, "README.md", "exec"), names)
    assert capsys.readouterr().out.split() == re.findall(r"print\(.*  # (\S+)", block)
    names["request"]["user"] = next(iter(names["USERS"]))
    assert names["passkeys"].register_options(names["request"]).status == 200


def test_the_agents_example_signs_a_user_in() -> None:
    block, *others = python_blocks("AGENTS.md")
    for other in others:
        compile(other, "AGENTS.md", "exec")
    names: dict[str, Any] = {}
    exec(compile(block, "AGENTS.md", "exec"), names)
    alice = SimpleNamespace(id=1, name="Alice", email=ALICE.name, passkey_handle=ALICE.handle, blocked=False)
    users = SimpleNamespace(
        by_id={1: alice}.get, by_email={ALICE.name: alice}.get, by_passkey_handle={ALICE.handle: alice}.get
    )
    settings = {
        "domain": "example.com",
        "app_name": "Example App",
        "origin": "https://example.com",
    }
    world, device = World(), Authenticator()
    handlers = names["build"](settings, users, world.challenges, world.credentials)
    world.clock.at = handlers._server._now()
    request = SimpleNamespace(session={"user_id": 1})
    options = handlers.register_options(request).body
    response = device.register(options["publicKey"])
    assert handlers.register(request, {"state": options["state"], "response": response}).status == 201

    def sign_in() -> Any:
        request.session = {}
        options = handlers.login_options(request, {"email": ALICE.name}).body
        body = {"state": options["state"], "response": device.respond(options["publicKey"])}
        return handlers.login(request, body)

    assert sign_in().body["user"] == {"id": 1, "name": "Alice"}
    assert request.session == {"user_id": 1}
    alice.blocked = True
    assert sign_in().status == 401
    assert "user_id" not in request.session


def test_the_agents_guide_names_every_handler_hook_and_setting() -> None:
    guide = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    handlers = [name for name in vars(PasskeyHandlers) if not name.startswith("_")]
    hooks = [name for name in inspect.signature(PasskeyHandlers).parameters if name != "server"]
    settings = PasskeyPolicy.__dataclass_fields__
    assert len(handlers) == 7
    assert [name for name in [*handlers, *hooks, *settings] if f"`{name}" not in guide] == []


def test_the_version_is_the_packages() -> None:
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert f'\nversion = "{__version__}"\n' in project

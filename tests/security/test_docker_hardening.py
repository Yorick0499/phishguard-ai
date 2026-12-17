"""Automated verification of Docker Compose Defense-in-Depth & Sandbox network isolation."""

from __future__ import annotations

from pathlib import Path


def test_docker_compose_hardening_controls() -> None:
    compose_text = Path("infra/docker-compose.yml").read_text(encoding="utf-8")

    # Verify strict internal network segmentation
    assert "backend_net:" in compose_text
    assert "sandbox_bridge_net:" in compose_text
    assert "sandbox_egress_net:" in compose_text
    assert "internal: true" in compose_text

    # Verify every hardened primitive is enforced across services
    assert compose_text.count("read_only: true") >= 7
    assert compose_text.count('cap_drop: ["ALL"]') >= 7
    assert compose_text.count('security_opt: ["no-new-privileges:true"]') >= 7
    assert compose_text.count("pids_limit:") >= 7
    assert compose_text.count("mem_limit:") >= 7

    # Verify sandbox block does NOT attach to backend_net (ignore comment lines)
    sandbox_section = compose_text.split("  sandbox:\n", 1)[1].split("\n  api:\n", 1)[0]
    sandbox_non_comments = "\n".join(
        line for line in sandbox_section.splitlines() if not line.lstrip().startswith("#")
    )
    assert "backend_net" not in sandbox_non_comments
    assert "sandbox_egress_net" in sandbox_non_comments
    assert "sandbox_bridge_net" in sandbox_non_comments


def test_no_pickle_or_unsafe_primitives_in_production_code() -> None:
    forbidden = (
        "import pickle",
        "from pickle",
        "import joblib",
        "from joblib",
        "shell=True",
        "dangerouslySetInnerHTML",
    )
    for root in (Path("packages/phishguard_core/src"), Path("services")):
        for py in root.rglob("*.py"):
            content = py.read_text(encoding="utf-8")
            for pat in forbidden:
                assert pat not in content, f"Forbidden pattern {pat!r} found in {py}"

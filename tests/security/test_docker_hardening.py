"""Automated verification of Docker Compose Defense-in-Depth, Fail-Closed Secrets & 2-Container Sandbox Isolation."""

from __future__ import annotations

from pathlib import Path


def test_docker_compose_hardening_controls() -> None:
    compose_text = Path("infra/docker-compose.yml").read_text(encoding="utf-8")

    # Verify strict internal network segmentation (including 2-container sandbox proxy isolation)
    assert "backend_net:" in compose_text
    assert "sandbox_bridge_net:" in compose_text
    assert "sandbox_proxy_net:" in compose_text
    assert "sandbox_egress_net:" in compose_text
    assert compose_text.count("internal: true") >= 3

    # Verify fail-closed secrets (F-04): zero insecure fallback passwords/tokens in production Compose
    for forbidden_secret in (
        "change_me_",
        "dev-only-sandbox-token",
        "redis-cli -a",
    ):
        assert forbidden_secret not in compose_text, (
            f"Insecure fallback/secret leak {forbidden_secret!r} in infra/docker-compose.yml"
        )
    assert "REDISCLI_AUTH:" in compose_text

    # Verify every hardened primitive is enforced across all 8 services
    assert compose_text.count("read_only: true") >= 8
    assert compose_text.count('cap_drop: ["ALL"]') >= 8
    assert compose_text.count('security_opt: ["no-new-privileges:true"]') >= 8
    assert compose_text.count("pids_limit:") >= 8
    assert compose_text.count("mem_limit:") >= 8

    # Verify sandbox browser container has ZERO access to backend_net AND ZERO direct sandbox_egress_net!
    sandbox_section = compose_text.split("  sandbox:\n", 1)[1].split("\n  api:\n", 1)[0]
    sandbox_non_comments = "\n".join(
        line for line in sandbox_section.splitlines() if not line.lstrip().startswith("#")
    )
    assert "backend_net" not in sandbox_non_comments
    assert "sandbox_egress_net" not in sandbox_non_comments
    assert "sandbox_bridge_net" in sandbox_non_comments
    assert "sandbox_proxy_net" in sandbox_non_comments
    assert "SANDBOX_EGRESS_PROXY:" in sandbox_non_comments

    # Verify sandbox-egress-proxy bridges ONLY sandbox_proxy_net and sandbox_egress_net
    proxy_section = compose_text.split("  sandbox-egress-proxy:\n", 1)[1].split(
        "\n  sandbox:\n", 1
    )[0]
    assert "backend_net" not in proxy_section
    assert "sandbox_proxy_net" in proxy_section
    assert "sandbox_egress_net" in proxy_section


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


def test_no_synthetic_label_conditioned_tier2_in_training() -> None:
    """Ensure audit F-01 label-conditioned synthetic Layer C generator and stale 0.99918 stay removed."""
    train_src = Path("ml/pipelines/train_benchmark.py").read_text(encoding="utf-8")
    assert "_synthesize_layer_c" not in train_src
    assert "_train_tier2_fusion" not in train_src
    for rep in ("ml/reports/benchmark_raw.json", "ml/reports/benchmark_report.json"):
        p = Path(rep)
        if p.is_file():
            assert "tier2_deep_fusion_val" not in p.read_text(encoding="utf-8")


def test_dockerfiles_buildable_from_clean_clone() -> None:
    """Dockerfiles MUST NOT COPY gitignored ml/artifacts or ml/data directories."""
    for df in ("services/api/Dockerfile", "services/worker_enrichment/Dockerfile"):
        txt = Path(df).read_text(encoding="utf-8")
        assert "COPY ml/artifacts" not in txt
        assert "COPY ml/data" not in txt

"""Security test suite: SSRF guard, DNS Rebinding, XSS defanging, and SHA-256 artifact integrity."""

from __future__ import annotations

from pathlib import Path

import pytest

from phishguard_core import (
    ArtifactIntegrityError,
    SSRFBlockedError,
    defang_url,
    is_ip_public,
    validate_url_syntax,
    verify_manifest,
    write_manifest,
)
from phishguard_core.ssrf_guard import validate_resolved_ips


@pytest.mark.parametrize(
    "malicious_url",
    [
        "http://127.0.0.1/admin",
        "http://127.0.0.2:8080/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://2130706433/",  # Decimal 127.0.0.1
        "http://0x7f000001/",  # Hex 127.0.0.1
        "http://0177.0.0.1/",  # Octal 127.0.0.1
        "http://0.0.0.0/",
        "http://10.0.0.1/internal",
        "http://172.16.5.4/internal",
        "http://192.168.1.1/router",
        "http://100.64.0.1/cgnat",
        "http://localhost/health",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://postgres:5432/",
        "http://redis:6379/",
        "http://sandbox:8090/",
        "http://foo.internal/",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "http://example.com/" + "a" * 3000,
        "http://example.com/a\r\nX-Injected: true",
    ],
)
def test_ssrf_blocks_all_forbidden_targets(malicious_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_url_syntax(malicious_url)


def test_ssrf_blocks_dual_homed_dns_rebinding() -> None:
    """If a domain resolves to both a public IP and an internal IP, block it completely."""
    assert is_ip_public("93.184.216.34") is True
    assert is_ip_public("127.0.0.1") is False
    assert is_ip_public("169.254.169.254") is False
    assert is_ip_public("100.64.1.1") is False
    assert is_ip_public("fc00::1") is False
    assert is_ip_public("fe80::1") is False

    assert validate_resolved_ips("example.com", ["93.184.216.34"]) == ("93.184.216.34",)

    with pytest.raises(SSRFBlockedError):
        validate_resolved_ips("rebind.attacker.com", ["93.184.216.34", "169.254.169.254"])

    with pytest.raises(SSRFBlockedError):
        validate_resolved_ips("empty.attacker.com", [])


def test_xss_payload_in_url_is_defanged() -> None:
    xss = 'https://evil.com/"><script>alert(1)</script>'
    defanged = defang_url(xss)
    assert defanged.startswith("hxxps://evil[.]com/")


def test_artifact_manifest_integrity_and_tamper_detection(tmp_path: Path) -> None:
    model_file = tmp_path / "model.onnx"
    model_file.write_bytes(b"fake-onnx-model-bytes-v1")
    write_manifest(tmp_path, ["model.onnx"])

    verified = verify_manifest(tmp_path)
    assert "model.onnx" in verified

    # Tampering MUST raise ArtifactIntegrityError
    model_file.write_bytes(b"tampered-bytes")
    with pytest.raises(ArtifactIntegrityError):
        verify_manifest(tmp_path)

    # Path traversal in manifest MUST raise ArtifactIntegrityError
    manifest = tmp_path / "manifest.sha256.json"
    manifest.write_text('{"artifacts": {"../etc/passwd": {"sha256": "00"}}}', encoding="utf-8")
    with pytest.raises(ArtifactIntegrityError):
        verify_manifest(tmp_path)

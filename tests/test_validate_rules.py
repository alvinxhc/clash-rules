from pathlib import Path

import yaml

from scripts.validate_rules import validate_directory


def write_rule(root: Path, name: str, payload: list[str]) -> None:
    (root / name).write_text(yaml.safe_dump({"payload": payload}, allow_unicode=True), encoding="utf-8")


def test_valid_domain_payload_passes(tmp_path):
    write_rule(tmp_path, "marco-direct.yaml", ["DOMAIN-SUFFIX,example.com"])
    write_rule(tmp_path, "marco-block.yaml", ["DOMAIN-SUFFIX,ads.example"])
    write_rule(tmp_path, "custom-direct.yaml", ["DOMAIN,router.example"])
    write_rule(tmp_path, "custom-proxy.yaml", ["DOMAIN-SUFFIX,proxy.example"])

    assert validate_directory(tmp_path) == []


def test_duplicate_domain_is_reported(tmp_path):
    write_rule(tmp_path, "marco-direct.yaml", ["DOMAIN-SUFFIX,Example.com", "DOMAIN-SUFFIX,example.com"])
    write_rule(tmp_path, "marco-block.yaml", [])
    write_rule(tmp_path, "custom-direct.yaml", [])
    write_rule(tmp_path, "custom-proxy.yaml", [])

    errors = validate_directory(tmp_path)

    assert any("duplicate" in error.lower() for error in errors)


def test_direct_reject_overlap_is_reported(tmp_path):
    write_rule(tmp_path, "marco-direct.yaml", ["DOMAIN-SUFFIX,example.com"])
    write_rule(tmp_path, "marco-block.yaml", ["DOMAIN-SUFFIX,example.com"])
    write_rule(tmp_path, "custom-direct.yaml", [])
    write_rule(tmp_path, "custom-proxy.yaml", [])

    errors = validate_directory(tmp_path)

    assert any("overlap" in error.lower() for error in errors)


def test_url_with_userinfo_is_reported(tmp_path):
    write_rule(tmp_path, "marco-direct.yaml", ["DOMAIN-SUFFIX,https://user:secret@example.com"])
    write_rule(tmp_path, "marco-block.yaml", [])
    write_rule(tmp_path, "custom-direct.yaml", [])
    write_rule(tmp_path, "custom-proxy.yaml", [])

    errors = validate_directory(tmp_path)

    assert any("credential" in error.lower() or "userinfo" in error.lower() for error in errors)


def test_unknown_rule_shape_is_reported(tmp_path):
    write_rule(tmp_path, "marco-direct.yaml", ["SOMETHING,example.com"])
    write_rule(tmp_path, "marco-block.yaml", [])
    write_rule(tmp_path, "custom-direct.yaml", [])
    write_rule(tmp_path, "custom-proxy.yaml", [])

    errors = validate_directory(tmp_path)

    assert any("unsupported" in error.lower() or "rule" in error.lower() for error in errors)

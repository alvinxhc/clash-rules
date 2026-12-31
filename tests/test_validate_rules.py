from pathlib import Path

import yaml

from scripts.validate_rules import collect_review_warnings, validate_directory


def write_rule(root: Path, name: str, payload: list[str]) -> None:
    (root / name).write_text(yaml.safe_dump({"payload": payload}, allow_unicode=True), encoding="utf-8")


def write_all_rules(root: Path, overrides: dict[str, list[str]] | None = None) -> None:
    overrides = overrides or {}
    for name in [
        "marco-direct.yaml",
        "marco-block.yaml",
        "custom-direct.yaml",
        "custom-proxy.yaml",
        "custom-v4.yaml",
        "custom-green.yaml",
        "custom-tiktok.yaml",
        "custom-reject.yaml",
    ]:
        write_rule(root, name, overrides.get(name, []))


def test_valid_domain_payload_passes(tmp_path):
    write_all_rules(tmp_path, {
        "marco-direct.yaml": ["DOMAIN-SUFFIX,example.com"],
        "marco-block.yaml": ["DOMAIN-SUFFIX,ads.example"],
        "custom-direct.yaml": ["DOMAIN,router.example"],
        "custom-proxy.yaml": ["DOMAIN-SUFFIX,proxy.example"],
    })

    assert validate_directory(tmp_path) == []


def test_duplicate_domain_is_reported(tmp_path):
    write_all_rules(tmp_path, {
        "marco-direct.yaml": ["DOMAIN-SUFFIX,Example.com", "DOMAIN-SUFFIX,example.com"],
    })

    errors = validate_directory(tmp_path)

    assert any("duplicate" in error.lower() for error in errors)


def test_direct_reject_overlap_is_reported(tmp_path):
    write_all_rules(tmp_path, {
        "marco-direct.yaml": ["DOMAIN-SUFFIX,example.com"],
        "marco-block.yaml": ["DOMAIN-SUFFIX,example.com"],
    })

    errors = validate_directory(tmp_path)

    assert any("overlap" in error.lower() for error in errors)


def test_url_with_userinfo_is_reported(tmp_path):
    write_all_rules(tmp_path, {
        "marco-direct.yaml": ["DOMAIN," + "https://user:" + "secret" + "@example.com"],
    })

    errors = validate_directory(tmp_path)

    assert any("credential" in error.lower() or "userinfo" in error.lower() for error in errors)


def test_unknown_rule_shape_is_reported(tmp_path):
    write_all_rules(tmp_path, {
        "marco-direct.yaml": ["SOMETHING,example.com"],
    })

    errors = validate_directory(tmp_path)

    assert any("unsupported" in error.lower() for error in errors)

def test_target_specific_rule_file_is_validated(tmp_path):
    write_all_rules(tmp_path, {
        "custom-v4.yaml": ["SOMETHING,example.com"],
    })

    errors = validate_directory(tmp_path)

    assert any("unsupported" in error.lower() for error in errors)

def test_invalid_ip_cidr_is_reported(tmp_path):
    write_all_rules(tmp_path, {
        "marco-direct.yaml": ["IP-CIDR,999.999.999.999/32,no-resolve"],
    })

    errors = validate_directory(tmp_path)

    assert any("invalid ip" in error.lower() or "cidr" in error.lower() for error in errors)


def test_unlabeled_uuid_is_reported(tmp_path):
    value = "550e8400" + "-e29b-41d4-a716-446655440000"
    write_all_rules(tmp_path, {
        "custom-direct.yaml": ["DOMAIN," + value],
    })

    errors = validate_directory(tmp_path)

    assert any("credential" in error.lower() or "secret" in error.lower() for error in errors)


def test_semantic_domain_overlap_is_reported(tmp_path):
    write_all_rules(tmp_path, {
        "marco-direct.yaml": ["DOMAIN-SUFFIX,example.com"],
        "marco-block.yaml": ["DOMAIN,ads.example.com"],
    })

    errors = validate_directory(tmp_path)

    assert any("overlap" in error.lower() for error in errors)


def test_domain_rule_extra_field_is_reported(tmp_path):
    write_all_rules(tmp_path, {
        "custom-direct.yaml": ["DOMAIN,example.com,unexpected"],
    })

    errors = validate_directory(tmp_path)

    assert any("field" in error.lower() or "option" in error.lower() for error in errors)


def test_ip_rule_requires_explicit_prefix(tmp_path):
    write_all_rules(tmp_path, {
        "custom-direct.yaml": ["IP-CIDR,192.0.2.1,no-resolve"],
    })

    errors = validate_directory(tmp_path)

    assert any("cidr" in error.lower() or "prefix" in error.lower() for error in errors)


def test_keyword_domain_overlap_is_reported(tmp_path):
    write_all_rules(tmp_path, {
        "custom-direct.yaml": ["DOMAIN-KEYWORD,stream"],
        "custom-reject.yaml": ["DOMAIN,stream.example.com"],
    })

    errors = validate_directory(tmp_path)

    assert any("overlap" in error.lower() for error in errors)


def test_keyword_suffix_overlap_is_reported(tmp_path):
    write_all_rules(tmp_path, {
        "custom-direct.yaml": ["DOMAIN-KEYWORD,stream"],
        "custom-reject.yaml": ["DOMAIN-SUFFIX,example.com"],
    })

    warnings = collect_review_warnings(tmp_path)

    assert any("possible" in warning.lower() and "overlap" in warning.lower() for warning in warnings)


def test_mixed_ip_overlap_does_not_crash(tmp_path):
    write_all_rules(tmp_path, {
        "custom-direct.yaml": ["IP-CIDR,8.8.8.0/24,no-resolve"],
        "custom-reject.yaml": ["IP-CIDR6,2001:4860::/32,no-resolve"],
    })

    assert validate_directory(tmp_path) == []


def test_quoted_json_secret_key_is_reported(tmp_path):
    write_all_rules(tmp_path)
    key = "pass" + "word"
    (tmp_path / "settings.json").write_text(
        '{"' + key + '": "example-secret"}\n',
        encoding="utf-8",
    )

    errors = validate_directory(tmp_path)

    assert any("credential" in error.lower() or "secret" in error.lower() for error in errors)


def test_proxy_uri_is_reported(tmp_path):
    write_all_rules(tmp_path)
    scheme = "tro" + "jan"
    (tmp_path / "proxy.txt").write_text(
        scheme + "://secret@example.com:443\n",
        encoding="utf-8",
    )

    errors = validate_directory(tmp_path)

    assert any("credential" in error.lower() or "secret" in error.lower() for error in errors)


def test_dotenv_secret_is_reported(tmp_path):
    write_all_rules(tmp_path)
    key = "pass" + "word"
    (tmp_path / ".env").write_text(key + "=example-secret\n", encoding="utf-8")

    errors = validate_directory(tmp_path)

    assert any("credential" in error.lower() or "secret" in error.lower() for error in errors)


def test_pem_private_key_is_reported(tmp_path):
    write_all_rules(tmp_path)
    marker = "-" * 5 + "BEGIN"
    (tmp_path / "private.pem").write_text(marker + " PRIVATE KEY-----\n", encoding="utf-8")

    errors = validate_directory(tmp_path)

    assert any("credential" in error.lower() or "secret" in error.lower() for error in errors)


def test_query_token_url_is_reported(tmp_path):
    write_all_rules(tmp_path)
    parameter = "auth" + "_key"
    (tmp_path / "media.txt").write_text(
        "https://example.com/stream?" + parameter + "=" + "abcdef0123456789" + "\n",
        encoding="utf-8",
    )

    errors = validate_directory(tmp_path)

    assert any("credential" in error.lower() or "secret" in error.lower() for error in errors)


def test_private_domain_rule_is_rejected(tmp_path):
    private_domain = "db" + "." + "internal"
    write_all_rules(tmp_path, {
        "custom-direct.yaml": ["DOMAIN," + private_domain],
    })

    errors = validate_directory(tmp_path)

    assert any("private endpoint" in error.lower() for error in errors)


def test_private_ip_rule_is_rejected(tmp_path):
    write_all_rules(tmp_path, {
        "custom-direct.yaml": ["IP-CIDR," + "192" + ".168.1.0/24,no-resolve"],
    })

    errors = validate_directory(tmp_path)

    assert any("private endpoint" in error.lower() for error in errors)


def test_private_endpoint_in_text_is_reported(tmp_path):
    write_all_rules(tmp_path)
    hostname = "db" + "." + "internal"
    (tmp_path / "notes.md").write_text("backend=" + hostname + "\n", encoding="utf-8")

    errors = validate_directory(tmp_path)

    assert any("credential" in error.lower() or "private endpoint" in error.lower() for error in errors)


def test_cookie_value_is_reported(tmp_path):
    write_all_rules(tmp_path)
    field = "Cookie"
    (tmp_path / "headers.txt").write_text(
        field + ": session=" + "abcdef0123456789" + "\n",
        encoding="utf-8",
    )

    errors = validate_directory(tmp_path)

    assert any("credential" in error.lower() or "secret" in error.lower() for error in errors)


def test_malformed_yaml_diagnostic_is_sanitized(tmp_path):
    write_all_rules(tmp_path)
    sample_value = "real-" + "secret-value"
    (tmp_path / "broken.yaml").write_text(
        "payload: [\"" + sample_value + "\n",
        encoding="utf-8",
    )

    errors = validate_directory(tmp_path)

    assert sample_value not in "\n".join(errors)


def test_subscription_token_url_is_reported(tmp_path):
    write_all_rules(tmp_path)
    token_path = "https://example.com/" + "sub/" + "abcdef0123456789abcdef0123456789abcdef0123456789" + "/rules.yaml\n"
    (tmp_path / "notes.txt").write_text(
        token_path,
        encoding="utf-8",
    )

    errors = validate_directory(tmp_path)

    assert any("credential" in error.lower() or "secret" in error.lower() for error in errors)

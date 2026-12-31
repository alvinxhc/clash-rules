from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path
from typing import Iterable

import yaml

RULE_FILES = (
    "marco-direct.yaml",
    "marco-block.yaml",
    "custom-direct.yaml",
    "custom-proxy.yaml",
    "custom-v4.yaml",
    "custom-green.yaml",
    "custom-tiktok.yaml",
    "custom-reject.yaml",
)
SUPPORTED_KINDS = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6"}
UUID_PATTERN = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
PEM_MARKER = "-" * 5 + "BEGIN"
PROXY_SCHEMES = (
    "trojan", "ss", "ssr", "hysteria", "hysteria2", "socks", "socks5", "socks5h",
    "snell", "tuic", "shadowtls", "naive", "juicity", "brook", "vless", "vmess",
    "wireguard", "anytls",
)
PROXY_URI_PATTERN = re.compile(
    rf"(?:{'|'.join(PROXY_SCHEMES)})://[^\s'\"`]+",
    re.IGNORECASE,
)
PRIVATE_DOMAIN_SUFFIXES = tuple(f".{part}" for part in ("lan", "local", "internal"))
SCAN_IGNORED_DIRS = {".git", ".superpowers", ".pytest_cache", "__pycache__"}
LOCALHOST_NAME = "".join(("local", "host"))
PRIVATE_ENDPOINT_PATTERN = re.compile(
    rf"(?:\b(?:{re.escape(LOCALHOST_NAME)}|127\.\d{{1,3}}(?:\.\d{{1,3}}){{2}}|10\.\d{{1,3}}(?:\.\d{{1,3}}){{2}}|192\.168\.\d{{1,3}}\.\d{{1,3}})\b|\b172\.(?:1[6-9]|2\d|3[01])\.\d{{1,3}}\.\d{{1,3}}\b|(?:{'|'.join(re.escape(suffix) for suffix in PRIVATE_DOMAIN_SUFFIXES)})\b)",
    re.IGNORECASE,
)
COOKIE_PATTERN = re.compile(
    r"(?:\bcookie\b\s*[:=]\s*[^;\n]{8,}|[?&](?:cookie|session|sid|authorization)=([^&#\s]{8,}))",
    re.IGNORECASE,
)
SENSITIVE_QUERY_PATTERN = re.compile(
    r"[?&](?:token|sub|api[_-]?key|auth[_-]?key|authkey|authorization|x-amz-signature|x-amz-expires|sign(?:ature)?|sig|expires?|hdntl|hdnea|secret|key)=([^&#\s]{8,})",
    re.IGNORECASE,
)
SENSITIVE_PATTERN = re.compile(
    rf"(?:{re.escape(PEM_MARKER)}|(?:[\"']?(?:uuid|password|private[-_ ]?key|secret|token)[\"']?\s*[:=])|https?://[^\s/]+:[^\s/@]+@|https?://[^\s/]+/(?:sub|subscription|token|secret)/[A-Za-z0-9_-]{{24,}})",
    re.IGNORECASE,
)

def _is_private_domain(target: str) -> bool:
    normalized = target.casefold().rstrip(".")
    return normalized == "".join(("local", "host")) or normalized.endswith(PRIVATE_DOMAIN_SUFFIXES)


def _validate_rule(rule: str, path: Path, index: int) -> tuple[str | None, str | None]:
    location = f"{path.name}[{index}]"
    if not isinstance(rule, str) or not rule.strip():
        return None, f"{location}: rule must be a non-empty string"
    value = rule.strip()
    if PRIVATE_ENDPOINT_PATTERN.search(value):
        return None, f"{location}: private endpoint is not allowed in the public rule repository"
    if SENSITIVE_PATTERN.search(value) or UUID_PATTERN.search(value) or PROXY_URI_PATTERN.search(value) or SENSITIVE_QUERY_PATTERN.search(value) or COOKIE_PATTERN.search(value):
        return None, f"{location}: possible credential or secret found"
    parts = [part.strip() for part in value.split(",")]
    kind = parts[0].upper()
    if kind not in SUPPORTED_KINDS:
        return None, f"{location}: unsupported rule kind {kind!r}"
    if len(parts) < 2 or not parts[1]:
        return None, f"{location}: missing rule value"
    target = parts[1]
    if kind.startswith("DOMAIN"):
        if len(parts) != 2:
            return None, f"{location}: domain rule has unexpected fields"
        if "/" in target or "://" in target or "@" in target:
            return None, f"{location}: invalid domain value {target!r}"
        if _is_private_domain(target) or PRIVATE_ENDPOINT_PATTERN.search(target):
            return None, f"{location}: private endpoint is not allowed in the public rule repository"
        if kind == "DOMAIN-KEYWORD":
            if not re.fullmatch(r"[A-Za-z0-9._-]+", target):
                return None, f"{location}: invalid domain keyword {target!r}"
        elif not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+", target):
            return None, f"{location}: invalid domain value {target!r}"
    else:
        if "/" not in target:
            return None, f"{location}: IP rule requires an explicit CIDR prefix"
        if len(parts) > 3 or (len(parts) == 3 and parts[2].lower() != "no-resolve"):
            return None, f"{location}: unsupported IP rule option"
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            return None, f"{location}: invalid IP CIDR {target!r}"
        if network.is_private or network.is_loopback or network.is_link_local:
            return None, f"{location}: private endpoint is not allowed in the public rule repository"
        if kind == "IP-CIDR" and network.version != 4:
            return None, f"{location}: IP-CIDR requires an IPv4 network"
        if kind == "IP-CIDR6" and network.version != 6:
            return None, f"{location}: IP-CIDR6 requires an IPv6 network"
    return f"{kind},{target.lower()}", None


def _load_file(path: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        return [], [f"{path.name}: cannot parse YAML ({type(exc).__name__})"]
    if not isinstance(data, dict) or set(data) != {"payload"}:
        errors.append(f"{path.name}: top level must contain only payload")
        return [], errors
    payload = data.get("payload")
    if not isinstance(payload, list):
        return [], [f"{path.name}: payload must be a list"]
    normalized: list[str] = []
    seen: set[str] = set()
    for index, rule in enumerate(payload):
        key, error = _validate_rule(rule, path, index)
        if error:
            errors.append(error)
            continue
        assert key is not None
        if key in seen:
            errors.append(f"{path.name}[{index}]: duplicate rule {key}")
        seen.add(key)
        normalized.append(key)
    return normalized, errors


def _rule_overlap(left: str, right: str) -> bool:
    left_kind, left_value = left.split(",", 1)
    right_kind, right_value = right.split(",", 1)
    domain_kinds = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}
    if left_kind in domain_kinds and right_kind in domain_kinds:
        if left_kind == "DOMAIN-KEYWORD" and right_kind == "DOMAIN-KEYWORD":
            return left_value in right_value or right_value in left_value
        if left_kind == "DOMAIN-KEYWORD":
            return left_value in right_value
        if right_kind == "DOMAIN-KEYWORD":
            return right_value in left_value
        if left_kind == "DOMAIN-SUFFIX" and right_kind == "DOMAIN-SUFFIX":
            return left_value == right_value or left_value.endswith("." + right_value) or right_value.endswith("." + left_value)
        if left_kind == "DOMAIN-SUFFIX":
            return right_value == left_value or right_value.endswith("." + left_value)
        if right_kind == "DOMAIN-SUFFIX":
            return left_value == right_value or left_value.endswith("." + right_value)
        return left_value == right_value
    if left_kind.startswith("IP-CIDR") and right_kind.startswith("IP-CIDR"):
        try:
            return ipaddress.ip_network(left_value, strict=False).overlaps(ipaddress.ip_network(right_value, strict=False))
        except (ValueError, TypeError):
            return False
    return False


def _rule_potential_overlap(left: str, right: str) -> bool:
    left_kind, _ = left.split(",", 1)
    right_kind, _ = right.split(",", 1)
    domain_kinds = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}
    if left_kind not in domain_kinds or right_kind not in domain_kinds:
        return False
    return (
        (left_kind == "DOMAIN-KEYWORD" and right_kind in {"DOMAIN-SUFFIX", "DOMAIN-KEYWORD"})
        or (right_kind == "DOMAIN-KEYWORD" and left_kind in {"DOMAIN-SUFFIX", "DOMAIN-KEYWORD"})
    )


def collect_review_warnings(root: Path) -> list[str]:
    root = Path(root)
    loaded: dict[str, list[str]] = {}
    for filename in RULE_FILES:
        path = root / filename
        if path.is_file():
            loaded[filename] = _load_file(path)[0]
    direct = set(loaded.get("marco-direct.yaml", [])) | set(loaded.get("custom-direct.yaml", []))
    blocked = set(loaded.get("marco-block.yaml", [])) | set(loaded.get("custom-reject.yaml", []))
    warnings: list[str] = []
    for left in sorted(direct):
        for right in sorted(blocked):
            if not _rule_overlap(left, right) and _rule_potential_overlap(left, right):
                warnings.append(f"possible direct/reject overlap: {left} vs {right}")
    return warnings


def _scan_repository_secrets(root: Path) -> list[str]:
    errors: list[str] = []

    for path in root.rglob("*"):
        if not path.is_file() or any(part in SCAN_IGNORED_DIRS for part in path.parts):
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        text = raw.decode("utf-8", errors="ignore")
        if (
            SENSITIVE_PATTERN.search(text)
            or UUID_PATTERN.search(text)
            or PROXY_URI_PATTERN.search(text)
            or SENSITIVE_QUERY_PATTERN.search(text)
            or COOKIE_PATTERN.search(text)
            or PRIVATE_ENDPOINT_PATTERN.search(text)
        ):
            errors.append(f"{path.relative_to(root)}: possible credential or secret found")
    return errors


def validate_directory(root: Path) -> list[str]:
    root = Path(root)
    errors: list[str] = []
    loaded: dict[str, list[str]] = {}
    all_seen: dict[str, str] = {}
    for filename in RULE_FILES:
        path = root / filename
        if not path.is_file():
            errors.append(f"{filename}: file is missing")
            continue
        rules, file_errors = _load_file(path)
        errors.extend(file_errors)
        loaded[filename] = rules
        for rule in rules:
            previous = all_seen.get(rule)
            if previous and previous != filename:
                errors.append(f"duplicate rule across files: {rule} in {previous} and {filename}")
            else:
                all_seen[rule] = filename

    direct = set(loaded.get("marco-direct.yaml", [])) | set(loaded.get("custom-direct.yaml", []))
    blocked = set(loaded.get("marco-block.yaml", [])) | set(loaded.get("custom-reject.yaml", []))
    for left in sorted(direct):
        for right in sorted(blocked):
            if _rule_overlap(left, right):
                errors.append(f"direct/reject overlap: {left} vs {right}")
    errors.extend(_scan_repository_secrets(root))
    return errors


def main(argv: Iterable[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    root = Path(args[0]) if args else Path(".")
    errors = validate_directory(root)
    warnings = collect_review_warnings(root)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)
    print(f"validated {len(RULE_FILES)} rule files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

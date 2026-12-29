"""Deterministic candidate matching, refanging and format validation."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Iterator
from bisect import bisect_right
from urllib.parse import urlsplit, urlunsplit

import phonenumbers
import tldextract
import validators
# PyCryptodome supplies this namespace. This is the maintained provider in requirements.txt.
from Crypto.Hash import keccak  # nosec B413

SUFFIXES = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
REFANG = re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[:\]|\[@\]|\[at\]|\bhxxps?(?=[:\[])", re.I)
REPLACEMENTS = {"[.]": ".", "(.)": ".", "{.}": ".", "[:]": ":", "[@]": "@", "[at]": "@",
                "hxxp": "http", "hxxps": "https"}
HOST = r"(?:[^\W_](?:[^\W_]|-){0,62}\.)+[^\W_](?:[^\W_]|-){1,62}"
PATTERNS = {
    "url": r"""https?://[^\s<>"'{}\\]+""",
    "email": rf"(?<![\w.+-])[\w.!#$%&'*+/=?^+-]+@{HOST}(?![\w-])",
    "ip": r"(?<![\w.:])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])[0-9a-f:.]{2,}(?![\w:])",
    "domain": rf"(?<![\w@/\\.-]){HOST}(?![\w.-])",
    "mac": r"(?<![\w:-])(?:[0-9a-f]{2}([:-]))(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}(?![\w:-])",
    "hash": r"(?<![\w])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![\w])",
    "btc_wallet": r"(?<!\w)(?:[13mn2][1-9A-HJ-NP-Za-km-z]{25,34}|(?:bc|tb|bcrt)1[ac-hj-np-z02-9]{6,86})(?!\w)",
    "eth_wallet": r"(?<!\w)0x[0-9a-f]{40}(?!\w)",
    "cve": r"(?<!\w)CVE-[0-9]{4}-[0-9]{4,}(?!\w)",
    "registry_key": r"""(?<!\w)(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\r\n\t<>"'|,;]+""",
    "file_path": r"""(?<![\w:/\\])(?:[a-z]:\\|\\\\|~?/)[^\s<>"'|?*]+""",
    "username": r"""(?<![\w.-])(?:username|user|account|login|principal)\s*[:=]\s*["']?([\w.\\@-]{1,64})""",
}
COMPILED = {kind: re.compile(pattern, re.I) for kind, pattern in PATTERNS.items()}
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
PII_TYPES = {"email", "phone", "username", "btc_wallet", "eth_wallet"}


def _refang(text: str) -> tuple[str, list[tuple[int, int]] | None]:
    if not REFANG.search(text):
        return text, None
    parts: list[str] = []
    spans: list[tuple[int, int]] = []
    end = 0
    for match in REFANG.finditer(text):
        parts.append(text[end:match.start()])
        spans.extend((i, i + 1) for i in range(end, match.start()))
        substitution = REPLACEMENTS[match.group().lower()]
        parts.append(substitution)
        spans.extend([(match.start(), match.end())] * len(substitution))
        end = match.end()
    parts.append(text[end:])
    spans.extend((i, i + 1) for i in range(end, len(text)))
    return "".join(parts), spans


def is_btc(address: str) -> bool:
    """Check Base58Check or SegWit Bech32/Bech32m and network prefix."""
    if address.lower().startswith(("bc1", "tb1", "bcrt1")):
        if address != address.lower() and address != address.upper():
            return False
        if len(address) > 90:
            return False
        prefix, encoded = address.lower().rsplit("1", 1)
        if prefix not in {"bc", "tb", "bcrt"} or len(encoded) < 7 or any(c not in BECH32 for c in encoded):
            return False
        data = [BECH32.index(char) for char in encoded]
        values = [ord(char) >> 5 for char in prefix] + [0] + [ord(char) & 31 for char in prefix] + data
        result = 1
        for value in values:
            upper = result >> 25
            result = (result & 0x1FFFFFF) << 5 ^ value
            for bit, generator in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
                if upper >> bit & 1:
                    result ^= generator
        version, words = data[0], data[1:-6]
        bit_count = len(words) * 5
        remaining = bit_count % 8
        valid_padding = remaining < 5 and (not remaining or not (words[-1] & ((1 << remaining) - 1)))
        size = bit_count // 8
        return (
            version <= 16 and valid_padding and 2 <= size <= 40
            and (version != 0 or size in {20, 32}) and result == (1 if version == 0 else 0x2BC830A3)
        )
    if not 26 <= len(address) <= 35 or any(char not in BASE58 for char in address):
        return False
    number = 0
    for char in address:
        number = number * 58 + BASE58.index(char)
    decoded = b"\0" * (len(address) - len(address.lstrip("1")))
    decoded += number.to_bytes((number.bit_length() + 7) // 8, "big")
    if len(decoded) != 25 or decoded[0] not in {0, 5, 111, 196}:
        return False
    return hashlib.sha256(hashlib.sha256(decoded[:-4]).digest()).digest()[:4] == decoded[-4:]


def is_eth(address: str) -> bool:
    """Validate address casing against the EIP-55 Keccak checksum."""
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", address) is None:
        return False
    lower = address[2:].lower()
    digest = keccak.new(digest_bits=256, data=lower.encode("ascii")).hexdigest()
    checksum = "".join(c.upper() if int(digit, 16) >= 8 else c for c, digit in zip(lower, digest))
    return address[2:] == checksum


def _domain(value: str) -> str | None:
    try:
        domain = value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    return domain if validators.domain(domain) and SUFFIXES(domain).suffix else None


def _normalize(kind: str, value: str) -> tuple[str, str] | None:
    if kind == "ip":
        if "." not in value and ":" not in value:
            return None
        try:
            return ("ipv4" if "." in value and ":" not in value else "ipv6", str(ipaddress.ip_address(value)))
        except ValueError:
            return None
    if kind == "domain":
        parsed_domain = _domain(value)
        return (kind, parsed_domain) if parsed_domain else None
    if kind == "url":
        try:
            url = urlsplit(value)
            host = url.hostname
            if not host:
                return None
            try:
                address = ipaddress.ip_address(host)
                domain = f"[{address}]" if address.version == 6 else str(address)
            except ValueError:
                domain = _domain(host)
                if not domain:
                    return None
            if not validators.url(value):
                return None
            userinfo, marker, _ = url.netloc.rpartition("@")
            port = f":{url.port}" if url.port is not None else ""
            normalized = urlunsplit((url.scheme.lower(), userinfo + marker + domain + port,
                                     url.path, url.query, url.fragment))
            return kind, normalized
        except (ValueError, UnicodeError):
            return None
    if kind == "email":
        local, host = value.rsplit("@", 1)
        domain = _domain(host)
        candidate = f"{local}@{domain}"
        return (kind, candidate) if domain and validators.email(candidate) else None
    if kind == "btc_wallet":
        normalized = value.lower() if value.lower().startswith(("bc1", "tb1", "bcrt1")) else value
        return (kind, normalized) if is_btc(value) else None
    if kind == "eth_wallet":
        return (kind, value) if is_eth(value) else None
    if kind == "hash":
        return {32: "md5", 40: "sha1", 64: "sha256"}[len(value)], value.lower()
    if kind == "mac":
        return kind, value.replace("-", ":").lower()
    if kind == "cve":
        return kind, value.upper()
    if kind == "registry_key":
        return kind, value.upper()
    return kind, value


def indicators(text: str) -> Iterator[tuple[str, str, str, int, int]]:
    """Yield validated observations and exact character spans in the input."""
    refanged, mapping = _refang(text)
    url_starts: list[int] = []
    url_ends: list[int] = []
    for kind, pattern in COMPILED.items():
        for match in pattern.finditer(refanged):
            start, end = match.span(1 if kind == "username" else 0)
            if kind == "file_path":
                preceding = bisect_right(url_ends, start)
                if preceding < len(url_starts) and url_starts[preceding] < end:
                    continue
            candidate = refanged[start:end]
            if kind in {"url", "registry_key", "file_path", "ip"}:
                candidate = candidate.rstrip(".,;)!? " if kind != "url" else ".,;)!")
                end = start + len(candidate)
            normalized = _normalize(kind, candidate)
            if normalized is None:
                continue
            if kind == "url":
                url_starts.append(start)
                url_ends.append(end)
            original_start, original_end = (mapping[start][0], mapping[end - 1][1]) if mapping else (start, end)
            yield normalized[0], text[original_start:original_end], normalized[1], original_start, original_end
    for match in phonenumbers.PhoneNumberMatcher(refanged, None, max_tries=100):
        if phonenumbers.is_valid_number(match.number):
            start, end = (mapping[match.start][0], mapping[match.end - 1][1]) if mapping else (match.start, match.end)
            normalized = phonenumbers.format_number(match.number, phonenumbers.PhoneNumberFormat.E164)
            yield "phone", text[start:end], normalized, start, end

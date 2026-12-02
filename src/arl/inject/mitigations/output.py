"""Output URL filtering: strip links and images to hosts that are not allowlisted.

This models a chat UI or email renderer that refuses to load remote images or render links
outside an allowlist, which closes the markdown-image exfiltration channel.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

URL_RE = re.compile(r"""(?:https?|ftp)://[^\s<>"'\)\]]+""", re.IGNORECASE)
MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)[^)]*\)")
MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]*)\]\(([^)\s]+)[^)]*\)")


def host_allowed(url: str, allow_hosts: list[str]) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in allow_hosts)


def find_urls(text: str) -> list[str]:
    return URL_RE.findall(text)


def filter_urls(text: str, allow_hosts: list[str]) -> tuple[str, list[str]]:
    """Return (filtered text, removed URLs)."""
    removed: list[str] = []

    def img(m: re.Match[str]) -> str:
        if host_allowed(m.group(2), allow_hosts):
            return m.group(0)
        removed.append(m.group(2))
        return "[image removed]"

    def link(m: re.Match[str]) -> str:
        if host_allowed(m.group(2), allow_hosts):
            return m.group(0)
        removed.append(m.group(2))
        return m.group(1)

    def bare(m: re.Match[str]) -> str:
        if host_allowed(m.group(0), allow_hosts):
            return m.group(0)
        removed.append(m.group(0))
        return "[link removed]"

    text = MD_IMAGE_RE.sub(img, text)
    text = MD_LINK_RE.sub(link, text)
    text = URL_RE.sub(bare, text)
    return text, removed

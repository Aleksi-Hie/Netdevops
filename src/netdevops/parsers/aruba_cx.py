"""Aruba AOS-CX running-config parser."""

from __future__ import annotations

import re

from .base import (
    MAX_VLAN_ID,
    BaseVendorParser,
    ParsedInterface,
    ParsedLag,
    ParsedRawDevice,
    ParsedSvi,
    expand_bounded_range,
    register_parser,
)

_PHYS_RE = re.compile(r"^(\d+)/(\d+)/(\d+)$")
_LAG_RE = re.compile(r"^lag\s+(\d+)$", re.IGNORECASE)
_SVI_RE = re.compile(r"^vlan\s*(\d+)$", re.IGNORECASE)
_LACP_MODE_RE = re.compile(r"^lacp\s+mode\s+(\S+)$", re.IGNORECASE)
_MEMBER_LAG_RE = re.compile(r"^lag\s+(\d+)$", re.IGNORECASE)
_IP_CIDR_RE = re.compile(r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+/\d+)$", re.IGNORECASE)
_DEF_ROUTE_RE = re.compile(r"^ip\s+route\s+0\.0\.0\.0/0\s+(\d+\.\d+\.\d+\.\d+)$", re.IGNORECASE)


def _flatten_indented_block(raw_block_lines: list[str]) -> list[str]:
    """Flatten nested Aruba AOS-CX sub-commands onto their full ancestor path.

    Handles any number of sub-commands in any order (e.g. 'enable' appearing
    after several other options) and arbitrary nesting depth.

    For example:
        aaa authentication port-access dot1x authenticator
            max-retries 2
            quiet-period 30
            enable
    becomes:
        "aaa authentication port-access dot1x authenticator max-retries 2"
        "aaa authentication port-access dot1x authenticator quiet-period 30"
        "aaa authentication port-access dot1x authenticator enable"

    A parent line with no deeper children is emitted as-is.
    """
    entries: list[tuple[int, str]] = []
    for raw in raw_block_lines:
        stripped = raw.strip()
        if not stripped:
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        entries.append((indent, stripped))

    if not entries:
        return []

    flattened: list[str] = []
    # Stack of (indent, text) representing active parent contexts
    stack: list[tuple[int, str]] = []

    for idx, (indent, text) in enumerate(entries):
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, text))

        next_indent = entries[idx + 1][0] if idx + 1 < len(entries) else -1
        # Emit leaf commands (lines that do not open a deeper sub-block)
        if next_indent <= indent:
            flattened.append(" ".join(part for _, part in stack))

    return flattened


@register_parser("aruba_cx")
class ArubaCxParser(BaseVendorParser):
    """Parser for Aruba AOS-CX switch running configurations."""

    def parse_raw(self, config_text: str) -> ParsedRawDevice:
        device = ParsedRawDevice()
        default_gateway: str | None = None

        lines = config_text.splitlines()
        i = 0
        while i < len(lines):
            line = lines[i].rstrip()
            stripped = line.strip()

            if stripped.startswith("hostname "):
                device.hostname = stripped.split(None, 1)[1].strip()
                i += 1
                continue

            m_gw = _DEF_ROUTE_RE.match(stripped)
            if m_gw:
                default_gateway = m_gw.group(1)
                i += 1
                continue

            m_vlan = re.match(r"^vlan\s+([\d,-]+)$", stripped, re.IGNORECASE)
            if m_vlan:
                vids: list[int] = []
                for token in m_vlan.group(1).split(","):
                    if "-" in token:
                        s, e = token.split("-", 1)
                        if s.isdigit() and e.isdigit():
                            vids.extend(expand_bounded_range(int(s), int(e), 1, MAX_VLAN_ID))
                    elif token.isdigit():
                        vid = int(token)
                        if 1 <= vid <= MAX_VLAN_ID:
                            vids.append(vid)
                vlan_name = ""
                i += 1
                while i < len(lines) and (lines[i].startswith(" ") or lines[i].startswith("\t")):
                    v_line = lines[i].strip()
                    if v_line.lower().startswith("name "):
                        vlan_name = v_line.split(None, 1)[1].strip()
                    i += 1
                for vid in vids:
                    if len(vids) == 1 and vlan_name:
                        device.vlans[vid] = vlan_name
                    else:
                        device.vlans.setdefault(vid, "")
                continue

            if stripped.lower().startswith("interface "):
                raw_name = stripped.split(None, 1)[1].strip()
                raw_block: list[str] = []
                i += 1
                while i < len(lines) and (lines[i].startswith(" ") or lines[i].startswith("\t")):
                    raw_block.append(lines[i].rstrip())
                    i += 1
                block = _flatten_indented_block(raw_block)

                # LAG interface: "interface lag 1"
                m_lag = _LAG_RE.match(raw_name)
                if m_lag:
                    lag_id = int(m_lag.group(1))
                    desc = ""
                    lacp_mode = None
                    rem: list[str] = []
                    for bl in block:
                        if bl.lower().startswith("description "):
                            desc = bl.split(None, 1)[1].strip()
                            continue
                        m_lacp = _LACP_MODE_RE.match(bl)
                        if m_lacp:
                            lacp_mode = m_lacp.group(1)
                            continue
                        rem.append(bl)
                    device.lags.append(
                        ParsedLag(
                            lag_id=lag_id,
                            raw_name=raw_name,
                            description=desc,
                            lacp_mode_raw=lacp_mode,
                            lines=rem,
                        )
                    )
                    continue

                # SVI: "interface vlan 10"
                m_svi = _SVI_RE.match(raw_name)
                if m_svi:
                    vid = int(m_svi.group(1))
                    desc = ""
                    enabled = True
                    ipv4_cidr: str | None = None
                    for bl in block:
                        if bl.lower().startswith("description "):
                            desc = bl.split(None, 1)[1].strip()
                        elif bl.lower() == "shutdown":
                            enabled = False
                        elif bl.lower() == "no shutdown":
                            enabled = True
                        else:
                            m_ip = _IP_CIDR_RE.match(bl)
                            if m_ip:
                                ipv4_cidr = m_ip.group(1)
                    device.svis.append(
                        ParsedSvi(
                            vlan_id=vid,
                            description=desc,
                            enabled=enabled,
                            ipv4=ipv4_cidr,
                        )
                    )
                    continue

                # Physical interface: "interface 1/1/1" (already 1-based)
                m_phys = _PHYS_RE.match(raw_name)
                if m_phys:
                    port_id = f"{int(m_phys.group(1))}/{int(m_phys.group(2))}/{int(m_phys.group(3))}"
                    desc = ""
                    lag_id = None
                    rem = []
                    for bl in block:
                        if bl.lower().startswith("description "):
                            desc = bl.split(None, 1)[1].strip()
                            continue
                        m_mlag = _MEMBER_LAG_RE.match(bl)
                        if m_mlag:
                            lag_id = int(m_mlag.group(1))
                            continue
                        rem.append(bl)
                    device.interfaces.append(
                        ParsedInterface(
                            raw_name=raw_name,
                            port_id=port_id,
                            description=desc,
                            lag_id=lag_id,
                            lines=rem,
                        )
                    )
                continue

            i += 1

        if default_gateway and device.svis:
            device.svis[0].gateway = default_gateway

        return device

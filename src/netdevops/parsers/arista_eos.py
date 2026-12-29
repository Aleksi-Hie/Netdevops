"""Arista EOS (720XP, 720DP, 710P, 7050, etc.) running-config parser."""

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

_ETH_3_RE = re.compile(r"^Ethernet(\d+)/(\d+)/(\d+)$", re.IGNORECASE)
_ETH_2_RE = re.compile(r"^Ethernet(\d+)/(\d+)$", re.IGNORECASE)
_ETH_1_RE = re.compile(r"^Ethernet(\d+)$", re.IGNORECASE)
_PO_RE = re.compile(r"^Port-Channel(\d+)$", re.IGNORECASE)
_SVI_RE = re.compile(r"^Vlan(\d+)$", re.IGNORECASE)
_CHANNEL_GROUP_RE = re.compile(
    r"^channel-group\s+(\d+)\s+mode\s+(\S+)$", re.IGNORECASE
)
_IP_CIDR_RE = re.compile(r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+/\d+)$", re.IGNORECASE)
_DEF_ROUTE_RE = re.compile(
    r"^ip\s+route\s+0\.0\.0\.0/0\s+(\d+\.\d+\.\d+\.\d+)$", re.IGNORECASE
)


def _normalize_arista_port(raw_name: str) -> str | None:
    """Normalize Arista Ethernet port names to 1-based 'stack/slot/port'."""
    m3 = _ETH_3_RE.match(raw_name)
    if m3:
        return f"{int(m3.group(1))}/{int(m3.group(2))}/{int(m3.group(3))}"
    m2 = _ETH_2_RE.match(raw_name)
    if m2:
        return f"1/{int(m2.group(1))}/{int(m2.group(2))}"
    m1 = _ETH_1_RE.match(raw_name)
    if m1:
        return f"1/1/{int(m1.group(1))}"
    return None


@register_parser("arista_eos")
class AristaEosParser(BaseVendorParser):
    """Parser for Arista EOS switch running configurations."""

    def parse_raw(self, config_text: str) -> ParsedRawDevice:
        device = ParsedRawDevice()
        default_gateway: str | None = None

        lines = config_text.splitlines()
        i = 0
        while i < len(lines):
            stripped = lines[i].strip()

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
                vname = ""
                i += 1
                while i < len(lines) and (lines[i].startswith(" ") or lines[i].startswith("\t")):
                    vl = lines[i].strip()
                    if vl.lower().startswith("name "):
                        vname = vl.split(None, 1)[1].strip()
                    i += 1
                for vid in vids:
                    device.vlans[vid] = vname if len(vids) == 1 else device.vlans.get(vid, "")
                continue

            if stripped.lower().startswith("interface "):
                raw_name = stripped.split(None, 1)[1].strip()
                block: list[str] = []
                i += 1
                while i < len(lines) and (lines[i].startswith(" ") or lines[i].startswith("\t")):
                    block.append(lines[i].strip())
                    i += 1

                m_po = _PO_RE.match(raw_name)
                if m_po:
                    lag_id = int(m_po.group(1))
                    desc = ""
                    rem: list[str] = []
                    for bl in block:
                        if bl.lower().startswith("description "):
                            desc = bl.split(None, 1)[1].strip()
                        else:
                            rem.append(bl)
                    device.lags.append(
                        ParsedLag(lag_id=lag_id, raw_name=raw_name, description=desc, lines=rem)
                    )
                    continue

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
                        ParsedSvi(vlan_id=vid, description=desc, enabled=enabled, ipv4=ipv4_cidr)
                    )
                    continue

                port_id = _normalize_arista_port(raw_name)
                if port_id is not None:
                    desc = ""
                    lag_id = None
                    lacp_mode = None
                    rem = []
                    for bl in block:
                        if bl.lower().startswith("description "):
                            desc = bl.split(None, 1)[1].strip()
                            continue
                        m_cg = _CHANNEL_GROUP_RE.match(bl)
                        if m_cg:
                            lag_id = int(m_cg.group(1))
                            lacp_mode = m_cg.group(2)
                            continue
                        rem.append(bl)
                    device.interfaces.append(
                        ParsedInterface(
                            raw_name=raw_name,
                            port_id=port_id,
                            description=desc,
                            lag_id=lag_id,
                            lacp_mode_raw=lacp_mode,
                            lines=rem,
                        )
                    )
                continue

            i += 1

        if default_gateway and device.svis:
            device.svis[0].gateway = default_gateway

        return device

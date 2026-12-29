"""Cisco IOS / IOS-XE running-config parser."""

from __future__ import annotations

import ipaddress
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

_PHYS_IFACE_RE = re.compile(
    r"^(?:FastEthernet|GigabitEthernet|TenGigabitEthernet|TwoGigabitEthernet|"
    r"TwentyFiveGigE|FortyGigabitEthernet|Ethernet|Fa|Gi|Te|Eth|Ge-?)"
    r"(\d+)/(\d+)/(\d+)$",
    re.IGNORECASE,
)
_PHYS_2PART_RE = re.compile(
    r"^(?:FastEthernet|GigabitEthernet|TenGigabitEthernet|Ethernet|Fa|Gi|Te|Eth|Ge-?)"
    r"(\d+)/(\d+)$",
    re.IGNORECASE,
)
_PO_RE = re.compile(r"^Port-channel(\d+)$", re.IGNORECASE)
_SVI_RE = re.compile(r"^Vlan(\d+)$", re.IGNORECASE)
_CHANNEL_GROUP_RE = re.compile(
    r"^channel-group\s+(\d+)\s+mode\s+(\S+)$", re.IGNORECASE
)
_IP_ADDR_RE = re.compile(
    r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)$", re.IGNORECASE
)


def _normalize_cisco_port(raw_name: str) -> str | None:
    """Normalize Cisco port names to 1-based 'stack/slot/port'.

    Cisco Catalyst switches use 0-based slot numbering (e.g., Gi1/0/1 -> 1/1/1,
    uplink Te1/1/1 -> 1/2/1).
    """
    m3 = _PHYS_IFACE_RE.match(raw_name)
    if m3:
        stack = int(m3.group(1))
        slot = int(m3.group(2)) + 1  # normalize 0-based Cisco slot to 1-based
        port = int(m3.group(3))
        return f"{max(stack, 1)}/{slot}/{port}"

    m2 = _PHYS_2PART_RE.match(raw_name)
    if m2:
        slot = int(m2.group(1)) + 1
        port = int(m2.group(2))
        return f"1/{slot}/{port}"

    return None


@register_parser("cisco_ios")
class CiscoIosParser(BaseVendorParser):
    """Parser for Cisco IOS / IOS-XE switch running configurations."""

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

            if stripped.startswith("ip default-gateway "):
                default_gateway = stripped.split(None, 2)[2].strip()
                i += 1
                continue

            # VLAN block: "vlan 10" or "vlan 10,20,30"
            m_vlan = re.match(r"^vlan\s+([\d,-]+)$", stripped, re.IGNORECASE)
            if m_vlan:
                vids: list[int] = []
                for token in m_vlan.group(1).split(","):
                    if "-" in token:
                        start, end = token.split("-", 1)
                        if start.isdigit() and end.isdigit():
                            vids.extend(expand_bounded_range(int(start), int(end), 1, MAX_VLAN_ID))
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
                    device.vlans[vid] = vlan_name if len(vids) == 1 else device.vlans.get(vid, "")
                continue

            # Interface block
            if stripped.lower().startswith("interface "):
                raw_name = stripped.split(None, 1)[1].strip()
                block: list[str] = []
                i += 1
                while i < len(lines) and (lines[i].startswith(" ") or lines[i].startswith("\t")):
                    block.append(lines[i].strip())
                    i += 1

                # Port-channel (LAG)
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

                # SVI (Vlan<id>)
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
                            m_ip = _IP_ADDR_RE.match(bl)
                            if m_ip:
                                net = ipaddress.IPv4Interface(
                                    f"{m_ip.group(1)}/{m_ip.group(2)}"
                                )
                                ipv4_cidr = str(net)
                    device.svis.append(
                        ParsedSvi(
                            vlan_id=vid,
                            description=desc,
                            enabled=enabled,
                            ipv4=ipv4_cidr,
                        )
                    )
                    continue

                # Physical interface
                port_id = _normalize_cisco_port(raw_name)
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

        # Attach default gateway to the first active SVI if present
        if default_gateway and device.svis:
            device.svis[0].gateway = default_gateway

        return device

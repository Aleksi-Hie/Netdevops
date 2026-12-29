"""Dell Networking OS 6 (DNOS 6 — N1500 / N2000 / N3000 / N4000 series) parser."""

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

# Dell N2024P / N2048P use Gi1/0/1..24 for 1G ports and Te1/0/1..2 for 10G uplinks
_GI_RE = re.compile(r"^(?:GigabitEthernet|FastEthernet|Gi|Fa)(\d+)/(\d+)/(\d+)$", re.IGNORECASE)
_UPLINK_RE = re.compile(
    r"^(?:TenGigabitEthernet|FortyGigabitEthernet|Te|Fo|Tw)(\d+)/(\d+)/(\d+)$",
    re.IGNORECASE,
)
_PO_RE = re.compile(r"^port-channel\s*(\d+)$", re.IGNORECASE)
_SVI_RE = re.compile(r"^vlan\s+(\d+)$", re.IGNORECASE)
_CHANNEL_GROUP_RE = re.compile(
    r"^channel-group\s+(\d+)\s+mode\s+(\S+)$", re.IGNORECASE
)
_IP_MASK_RE = re.compile(
    r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)$", re.IGNORECASE
)
_IP_CIDR_RE = re.compile(r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+/\d+)$", re.IGNORECASE)
_DEF_ROUTE_RE = re.compile(
    r"^ip\s+route\s+0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)$", re.IGNORECASE
)


def _unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text[1:-1]
    return text


def _normalize_dell_port(raw_name: str) -> str | None:
    """Normalize Dell OS6 port names to 1-based 'stack/slot/port'.

    On N2024P / N2048P, both 1G base ports (Gi1/0/1) and 10G uplinks (Te1/0/1)
    use slot 0. Base 1G ports map to slot 1 (1/1/x) and 10G/40G uplinks map to
    slot 2 (1/2/x) when their raw slot is 0, avoiding collisions.
    """
    m_gi = _GI_RE.match(raw_name)
    if m_gi:
        stack = max(int(m_gi.group(1)), 1)
        slot = int(m_gi.group(2)) + 1
        port = int(m_gi.group(3))
        return f"{stack}/{slot}/{port}"

    m_up = _UPLINK_RE.match(raw_name)
    if m_up:
        stack = max(int(m_up.group(1)), 1)
        raw_slot = int(m_up.group(2))
        slot = 2 if raw_slot == 0 else raw_slot + 1
        port = int(m_up.group(3))
        return f"{stack}/{slot}/{port}"

    return None


@register_parser("dell_os6")
class DellOs6Parser(BaseVendorParser):
    """Parser for Dell Networking OS 6 (e.g., N2024P, N2048P, N3024) configs.

    DNOS 6 uses unindented blocks terminated by 'exit' and often wraps
    hostnames, VLAN names, and interface descriptions in double quotes.
    """

    def parse_raw(self, config_text: str) -> ParsedRawDevice:
        device = ParsedRawDevice()
        default_gateway: str | None = None

        lines = config_text.splitlines()
        i = 0
        while i < len(lines):
            stripped = lines[i].strip()
            if not stripped or stripped.startswith("!"):
                i += 1
                continue

            if stripped.lower().startswith("hostname "):
                device.hostname = _unquote(stripped.split(None, 1)[1])
                i += 1
                continue

            if stripped.lower().startswith("ip default-gateway "):
                default_gateway = stripped.split(None, 2)[2].strip()
                i += 1
                continue

            m_gw = _DEF_ROUTE_RE.match(stripped)
            if m_gw:
                default_gateway = m_gw.group(1)
                i += 1
                continue

            # VLAN block: "vlan 10" or "vlan 10,20,30-35" ... "exit"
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
                while i < len(lines):
                    v_line = lines[i].strip()
                    i += 1
                    if v_line.lower() == "exit":
                        break
                    if v_line.lower().startswith("name "):
                        vlan_name = _unquote(v_line.split(None, 1)[1])
                for vid in vids:
                    if len(vids) == 1 and vlan_name:
                        device.vlans[vid] = vlan_name
                    else:
                        device.vlans.setdefault(vid, "")
                continue

            # Interface block: "interface <name>" ... "exit"
            if stripped.lower().startswith("interface "):
                raw_name = stripped.split(None, 1)[1].strip()
                block: list[str] = []
                i += 1
                while i < len(lines):
                    b_line = lines[i].strip()
                    i += 1
                    if b_line.lower() == "exit":
                        break
                    if b_line and not b_line.startswith("!"):
                        block.append(b_line)

                # Port-channel (LAG): "interface port-channel 1"
                m_po = _PO_RE.match(raw_name)
                if m_po:
                    lag_id = int(m_po.group(1))
                    desc = ""
                    rem: list[str] = []
                    for bl in block:
                        if bl.lower().startswith("description "):
                            desc = _unquote(bl.split(None, 1)[1])
                        else:
                            rem.append(bl)
                    device.lags.append(
                        ParsedLag(
                            lag_id=lag_id,
                            raw_name=raw_name,
                            description=desc,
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
                            desc = _unquote(bl.split(None, 1)[1])
                        elif bl.lower() == "shutdown":
                            enabled = False
                        elif bl.lower() == "no shutdown":
                            enabled = True
                        else:
                            m_mask = _IP_MASK_RE.match(bl)
                            if m_mask:
                                net = ipaddress.IPv4Interface(
                                    f"{m_mask.group(1)}/{m_mask.group(2)}"
                                )
                                ipv4_cidr = str(net)
                            else:
                                m_cidr = _IP_CIDR_RE.match(bl)
                                if m_cidr:
                                    ipv4_cidr = m_cidr.group(1)
                    device.svis.append(
                        ParsedSvi(
                            vlan_id=vid,
                            description=desc,
                            enabled=enabled,
                            ipv4=ipv4_cidr,
                        )
                    )
                    continue

                # Physical interface: Gi1/0/1, Te1/0/1, etc.
                port_id = _normalize_dell_port(raw_name)
                if port_id is not None:
                    desc = ""
                    lag_id = None
                    lacp_mode = None
                    rem = []
                    for bl in block:
                        if bl.lower().startswith("description "):
                            desc = _unquote(bl.split(None, 1)[1])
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

        # DNOS 6 auto-creates unused port-channel interfaces by default;
        # only keep LAGs that have at least one physical member interface.
        used_lag_ids = {
            iface.lag_id for iface in device.interfaces if iface.lag_id is not None
        }
        device.lags = [lag for lag in device.lags if lag.lag_id in used_lag_ids]

        if default_gateway and device.svis:
            device.svis[0].gateway = default_gateway

        return device

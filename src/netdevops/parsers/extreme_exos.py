"""Extreme Networks EXOS / Switch Engine (X440-G2, X460-G2, 5320, 5420) parser."""

from __future__ import annotations

import ipaddress
import re

from .base import (
    MAX_PORT_NUM,
    BaseVendorParser,
    ParsedInterface,
    ParsedLag,
    ParsedRawDevice,
    ParsedSvi,
    expand_bounded_range,
    register_parser,
)


def _unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text[1:-1]
    return text


def _normalize_exos_port(token: str) -> str | None:
    """Normalize EXOS port names ('1' -> '1/1/1', '2:24' -> '2/1/24')."""
    token = token.strip()
    if token.isdigit():
        return f"1/1/{int(token)}"
    m = re.match(r"^(\d+):(\d+)$", token)
    if m:
        return f"{int(m.group(1))}/1/{int(m.group(2))}"
    return None


def _expand_exos_ports(spec: str) -> list[str]:
    """Expand EXOS port lists like '1-3,5' or '1:1-1:3,1:24'."""
    out: list[str] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            s, e = part.split("-", 1)
            if s.isdigit() and e.isdigit():
                for p in expand_bounded_range(int(s), int(e), 1, MAX_PORT_NUM):
                    out.append(str(p))
            else:
                m1 = re.match(r"^(\d+):(\d+)$", s)
                m2 = re.match(r"^(?:(\d+):)?(\d+)$", e)
                if m1 and m2:
                    slot = m1.group(1)
                    for p in expand_bounded_range(int(m1.group(2)), int(m2.group(2)), 1, MAX_PORT_NUM):
                        out.append(f"{slot}:{p}")
        else:
            out.append(part)
    return out


@register_parser("extreme_exos")
class ExtremeExosParser(BaseVendorParser):
    """Parser for Extreme Networks EXOS / Switch Engine configurations."""

    def parse_raw(self, config_text: str) -> ParsedRawDevice:
        device = ParsedRawDevice()
        default_gateway: str | None = None

        vlan_name_to_id: dict[str, int] = {}
        port_lines: dict[str, list[str]] = {}
        port_raw_names: dict[str, str] = {}
        port_descs: dict[str, str] = {}

        # EXOS sharing (LAG): master_port_token -> (lag_id, lacp_mode, member_port_ids)
        master_to_lag: dict[str, int] = {}
        port_lag: dict[str, tuple[int, str]] = {}
        lag_lacp: dict[int, str] = {}
        lag_untagged: dict[int, int] = {}
        lag_tagged: dict[int, list[int]] = {}
        lag_descs: dict[int, str] = {}

        port_untagged: dict[str, int] = {}
        port_tagged: dict[str, list[int]] = {}

        def _ensure_port(tok: str) -> str | None:
            pid = _normalize_exos_port(tok)
            if pid:
                port_raw_names.setdefault(pid, tok)
                port_lines.setdefault(pid, [])
            return pid

        for raw_line in config_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            # Hostname: configure snmp sysName "sw-extreme-x440"
            m = re.match(r"^configure\s+snmp\s+sysName\s+(.+)$", line, re.IGNORECASE)
            if m:
                device.hostname = _unquote(m.group(1))
                continue

            # Default route: configure iproute add default 10.10.10.1
            m = re.match(
                r"^configure\s+iproute\s+add\s+default\s+(\d+\.\d+\.\d+\.\d+)$",
                line,
                re.IGNORECASE,
            )
            if m:
                default_gateway = m.group(1)
                continue

            # Create VLAN (1-line: create vlan "MANAGEMENT" tag 10)
            m = re.match(
                r"^create\s+vlan\s+(\"[^\"]+\"|\S+)\s+tag\s+(\d+)$",
                line,
                re.IGNORECASE,
            )
            if m:
                vname, vid = _unquote(m.group(1)), int(m.group(2))
                device.vlans[vid] = vname
                vlan_name_to_id[vname.lower()] = vid
                continue

            # Configure VLAN tag (2-line format: create vlan "X" + configure vlan X tag 50)
            m = re.match(
                r"^configure\s+vlan\s+(\"[^\"]+\"|\S+)\s+tag\s+(\d+)$",
                line,
                re.IGNORECASE,
            )
            if m:
                vname, vid = _unquote(m.group(1)), int(m.group(2))
                device.vlans[vid] = vname
                vlan_name_to_id[vname.lower()] = vid
                continue

            # SVI IP: configure vlan MANAGEMENT ipaddress 10.10.10.7/24 (or mask)
            m = re.match(
                r"^configure\s+vlan\s+(\"[^\"]+\"|\S+)\s+ipaddress\s+(\d+\.\d+\.\d+\.\d+(?:/\d+)?)(?:\s+(\d+\.\d+\.\d+\.\d+))?$",
                line,
                re.IGNORECASE,
            )
            if m:
                vname = _unquote(m.group(1))
                vid = vlan_name_to_id.get(vname.lower())
                if vid is not None:
                    ip_str = m.group(2)
                    if m.group(3):
                        ip_str = str(ipaddress.IPv4Interface(f"{ip_str}/{m.group(3)}"))
                    device.svis.append(
                        ParsedSvi(vlan_id=vid, description=vname, enabled=True, ipv4=ip_str)
                    )
                continue

            # LAG (sharing): enable sharing 25 grouping 25-26 algorithm ... lacp
            m = re.match(
                r"^enable\s+sharing\s+(\S+)\s+grouping\s+(\S+)(.*)$",
                line,
                re.IGNORECASE,
            )
            if m:
                master = m.group(1)
                members = _expand_exos_ports(m.group(2))
                rest = m.group(3).lower()
                lag_id = int(master.split(":")[-1])
                mode = "lacp" if "lacp" in rest else "static"
                master_to_lag[master] = lag_id
                lag_lacp[lag_id] = mode
                for tok in members:
                    pid = _ensure_port(tok)
                    if pid:
                        port_lag[pid] = (lag_id, mode)
                continue

            # Port description: configure ports 1 display-string "Desk 701"
            m = re.match(
                r"^configure\s+ports\s+(\S+)\s+(?:display-string|description-string)\s+(.+)$",
                line,
                re.IGNORECASE,
            )
            if m:
                tok, desc = m.group(1), _unquote(m.group(2))
                if tok in master_to_lag:
                    lag_descs[master_to_lag[tok]] = desc
                pid = _ensure_port(tok)
                if pid:
                    port_descs[pid] = desc
                continue

            # Disable port: disable ports 23
            m = re.match(r"^disable\s+ports\s+(\S+)$", line, re.IGNORECASE)
            if m:
                for tok in _expand_exos_ports(m.group(1)):
                    pid = _ensure_port(tok)
                    if pid:
                        port_lines[pid].append("disable port")
                continue

            # Netlogin 802.1X: enable netlogin ports 1 dot1x
            m = re.match(
                r"^enable\s+netlogin\s+ports\s+(\S+)\s+(.+)$", line, re.IGNORECASE
            )
            if m:
                rest = m.group(2).strip().lower()
                for tok in _expand_exos_ports(m.group(1)):
                    pid = _ensure_port(tok)
                    if pid:
                        port_lines[pid].append(f"enable netlogin {rest}")
                continue

            # VLAN port membership: configure vlan CORP_USERS add ports 1 untagged|tagged
            m = re.match(
                r"^configure\s+vlan\s+(\"[^\"]+\"|\S+)\s+add\s+ports\s+(\S+)\s+(untagged|tagged)$",
                line,
                re.IGNORECASE,
            )
            if m:
                vname = _unquote(m.group(1))
                vid = vlan_name_to_id.get(vname.lower())
                tag_type = m.group(3).lower()
                if vid is not None:
                    for tok in _expand_exos_ports(m.group(2)):
                        if tok in master_to_lag:
                            lid = master_to_lag[tok]
                            if tag_type == "untagged":
                                lag_untagged[lid] = vid
                            else:
                                lag_tagged.setdefault(lid, []).append(vid)
                        else:
                            pid = _ensure_port(tok)
                            if pid:
                                if tag_type == "untagged":
                                    port_untagged[pid] = vid
                                else:
                                    port_tagged.setdefault(pid, []).append(vid)
                continue

            # Any other port-scoped command: configure ports <port> <rest>
            m = re.match(r"^configure\s+ports\s+(\S+)\s+(.+)$", line, re.IGNORECASE)
            if m:
                for tok in _expand_exos_ports(m.group(1)):
                    pid = _ensure_port(tok)
                    if pid:
                        port_lines[pid].append(m.group(2).strip())
                continue

        # Build LAGs
        for lag_id in sorted(lag_lacp.keys()):
            l_lines: list[str] = []
            untag = lag_untagged.get(lag_id)
            tags = sorted(set(lag_tagged.get(lag_id, [])))
            if tags:
                all_vlans = sorted(set(([untag] if untag else []) + tags))
                l_lines.append("mode trunk")
                if untag:
                    l_lines.append(f"untagged vlan {untag}")
                l_lines.append("allowed vlans " + ",".join(str(v) for v in all_vlans))
            elif untag:
                l_lines.append(f"untagged vlan {untag}")
            device.lags.append(
                ParsedLag(
                    lag_id=lag_id,
                    raw_name=f"sharing:{lag_id}",
                    description=lag_descs.get(lag_id, ""),
                    lacp_mode_raw=lag_lacp[lag_id],
                    lines=l_lines,
                )
            )

        # Build physical interfaces
        for pid in sorted(
            port_lines.keys(), key=lambda s: tuple(int(x) for x in s.split("/"))
        ):
            if pid in port_lag:
                lag_id, mode = port_lag[pid]
                device.interfaces.append(
                    ParsedInterface(
                        raw_name=port_raw_names[pid],
                        port_id=pid,
                        description=port_descs.get(pid, ""),
                        lag_id=lag_id,
                        lacp_mode_raw=mode,
                        lines=port_lines[pid],
                    )
                )
                continue

            p_lines = list(port_lines[pid])
            untag = port_untagged.get(pid)
            tags = sorted(set(port_tagged.get(pid, [])))
            if tags:
                all_vlans = sorted(set(([untag] if untag else []) + tags))
                p_lines.append("mode trunk")
                if untag:
                    p_lines.append(f"untagged vlan {untag}")
                p_lines.append("allowed vlans " + ",".join(str(v) for v in all_vlans))
            elif untag:
                p_lines.append(f"untagged vlan {untag}")

            device.interfaces.append(
                ParsedInterface(
                    raw_name=port_raw_names[pid],
                    port_id=pid,
                    description=port_descs.get(pid, ""),
                    lines=p_lines,
                )
            )

        if default_gateway and device.svis:
            device.svis[0].gateway = default_gateway

        return device

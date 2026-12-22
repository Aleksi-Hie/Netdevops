"""Juniper Junos OS (EX series — EX2200, EX2300, EX3400, EX4100, EX4300) set-format parser."""

from __future__ import annotations

import re

from .base import (
    BaseVendorParser,
    ParsedInterface,
    ParsedLag,
    ParsedRawDevice,
    ParsedSvi,
    register_parser,
)

_PHYS_RE = re.compile(r"^(?:ge|xe|et|mge)-(\d+)/(\d+)/(\d+)$", re.IGNORECASE)
_AE_RE = re.compile(r"^ae(\d+)$", re.IGNORECASE)
_SVI_RE = re.compile(r"^(?:irb|vlan)\.(\d+)$", re.IGNORECASE)


def _unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text[1:-1]
    return text


def _normalize_junos_port(raw_name: str) -> str | None:
    """Normalize 0-based Junos port names (ge-0/0/0, xe-0/2/0) to 1-based stack/slot/port."""
    m = _PHYS_RE.match(raw_name)
    if not m:
        return None
    stack = int(m.group(1)) + 1
    slot = int(m.group(2)) + 1
    port = int(m.group(3)) + 1
    return f"{stack}/{slot}/{port}"


@register_parser("juniper_junos")
class JuniperJunosParser(BaseVendorParser):
    """Parser for Juniper Junos OS 'display set' switch configurations."""

    def parse_raw(self, config_text: str) -> ParsedRawDevice:
        device = ParsedRawDevice()
        default_gateway: str | None = None

        vlan_name_to_id: dict[str, int] = {}
        svi_by_unit: dict[int, ParsedSvi] = {}

        port_lines: dict[str, list[str]] = {}
        port_raw_names: dict[str, str] = {}
        port_descs: dict[str, str] = {}
        port_lag: dict[str, int] = {}
        port_vlan_members: dict[str, list[str]] = {}
        port_mode: dict[str, str] = {}
        port_native: dict[str, str] = {}

        lag_lines: dict[int, list[str]] = {}
        lag_descs: dict[int, str] = {}
        lag_lacp: dict[int, str] = {}
        lag_vlan_members: dict[int, list[str]] = {}
        lag_mode: dict[int, str] = {}
        lag_native: dict[int, str] = {}

        def _ensure_port(raw_name: str) -> str | None:
            pid = _normalize_junos_port(raw_name)
            if pid:
                port_raw_names.setdefault(pid, raw_name)
                port_lines.setdefault(pid, [])
            return pid

        for raw_line in config_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or not line.startswith("set "):
                continue

            # Hostname
            m = re.match(r"^set\s+system\s+host-name\s+(.+)$", line)
            if m:
                device.hostname = _unquote(m.group(1))
                continue

            # Default route
            m = re.match(
                r"^set\s+routing-options\s+static\s+route\s+0\.0\.0\.0/0\s+next-hop\s+(\S+)$",
                line,
            )
            if m:
                default_gateway = m.group(1)
                continue

            # VLAN definitions: set vlans CORP_USERS vlan-id 20
            m = re.match(r"^set\s+vlans\s+(\S+)\s+vlan-id\s+(\d+)$", line)
            if m:
                vname, vid = _unquote(m.group(1)), int(m.group(2))
                device.vlans[vid] = vname
                vlan_name_to_id[vname] = vid
                continue

            # SVI: set interfaces irb unit 10 ...
            m = re.match(
                r"^set\s+interfaces\s+(?:irb|vlan)\s+unit\s+(\d+)\s+(.+)$", line
            )
            if m:
                unit = int(m.group(1))
                rest = m.group(2)
                svi = svi_by_unit.setdefault(unit, ParsedSvi(vlan_id=unit))
                if rest.startswith("description "):
                    svi.description = _unquote(rest.split(None, 1)[1])
                elif rest == "disable":
                    svi.enabled = False
                else:
                    m_ip = re.match(r"^family\s+inet\s+address\s+(\S+)$", rest)
                    if m_ip:
                        svi.ipv4 = m_ip.group(1)
                continue

            # 802.1X: set protocols dot1x authenticator interface ge-0/0/0.0 ...
            m = re.match(
                r"^set\s+protocols\s+dot1x\s+authenticator\s+interface\s+(\S+?)(?:\.0)?(?:\s+(.+))?$",
                line,
            )
            if m:
                pid = _ensure_port(m.group(1))
                if pid:
                    suffix = f" {m.group(2)}" if m.group(2) else ""
                    port_lines[pid].append(f"dot1x authenticator{suffix}")
                continue

            # Interfaces (physical or ae<id>)
            m = re.match(r"^set\s+interfaces\s+(\S+)\s+(.+)$", line)
            if m:
                ifname, rest = m.group(1), m.group(2)

                # LAG interface (ae<id>)
                m_ae = _AE_RE.match(ifname)
                if m_ae:
                    lag_id = int(m_ae.group(1))
                    lag_lines.setdefault(lag_id, [])
                    if rest.startswith("description "):
                        lag_descs[lag_id] = _unquote(rest.split(None, 1)[1])
                    elif rest.startswith("aggregated-ether-options lacp "):
                        lag_lacp[lag_id] = rest.split()[-1]
                    elif rest.startswith("native-vlan-id "):
                        lag_native[lag_id] = rest.split()[-1]
                    else:
                        m_mode = re.match(
                            r"^unit\s+0\s+family\s+ethernet-switching\s+(?:interface-mode|port-mode)\s+(\S+)$",
                            rest,
                        )
                        m_mem = re.match(
                            r"^unit\s+0\s+family\s+ethernet-switching\s+vlan\s+members\s+(.+)$",
                            rest,
                        )
                        if m_mode:
                            lag_mode[lag_id] = m_mode.group(1)
                        elif m_mem:
                            raw_m = m_mem.group(1).strip("[] ")
                            lag_vlan_members.setdefault(lag_id, []).extend(raw_m.split())
                        else:
                            lag_lines[lag_id].append(rest)
                    continue

                # Physical interface
                pid = _ensure_port(ifname)
                if pid:
                    if rest.startswith("description "):
                        port_descs[pid] = _unquote(rest.split(None, 1)[1])
                    elif re.match(r"^ether-options\s+802\.3ad\s+ae(\d+)$", rest):
                        port_lag[pid] = int(rest.split("ae")[-1])
                    elif rest.startswith("native-vlan-id "):
                        port_native[pid] = rest.split()[-1]
                    else:
                        m_mode = re.match(
                            r"^unit\s+0\s+family\s+ethernet-switching\s+(?:interface-mode|port-mode)\s+(\S+)$",
                            rest,
                        )
                        m_mem = re.match(
                            r"^unit\s+0\s+family\s+ethernet-switching\s+vlan\s+members\s+(.+)$",
                            rest,
                        )
                        if m_mode:
                            port_mode[pid] = m_mode.group(1)
                        elif m_mem:
                            raw_m = m_mem.group(1).strip("[] ")
                            port_vlan_members.setdefault(pid, []).extend(raw_m.split())
                        else:
                            port_lines[pid].append(rest)
                continue

        def _resolve_vlan_token(tok: str) -> str:
            tok = _unquote(tok)
            if tok.isdigit() or tok.lower() == "all":
                return tok
            return str(vlan_name_to_id.get(tok, tok))

        # Finalize SVIs
        for unit in sorted(svi_by_unit.keys()):
            device.svis.append(svi_by_unit[unit])
        if default_gateway and device.svis:
            device.svis[0].gateway = default_gateway

        # Finalize LAGs
        for lag_id in sorted(lag_lines.keys()):
            l_lines = list(lag_lines[lag_id])
            mode = lag_mode.get(lag_id)
            if mode:
                l_lines.append(f"interface-mode {mode}")
            if lag_id in lag_native:
                l_lines.append(f"native-vlan-id {_resolve_vlan_token(lag_native[lag_id])}")
            members = lag_vlan_members.get(lag_id, [])
            if members:
                resolved = [_resolve_vlan_token(m) for m in members]
                l_lines.append("vlan members " + ",".join(resolved))
            device.lags.append(
                ParsedLag(
                    lag_id=lag_id,
                    raw_name=f"ae{lag_id}",
                    description=lag_descs.get(lag_id, ""),
                    lacp_mode_raw=lag_lacp.get(lag_id, "active"),
                    lines=l_lines,
                )
            )

        # Finalize physical interfaces
        for pid in sorted(
            port_lines.keys(), key=lambda s: tuple(int(x) for x in s.split("/"))
        ):
            if pid in port_lag:
                device.interfaces.append(
                    ParsedInterface(
                        raw_name=port_raw_names[pid],
                        port_id=pid,
                        description=port_descs.get(pid, ""),
                        lag_id=port_lag[pid],
                        lines=port_lines[pid],
                    )
                )
                continue

            p_lines = list(port_lines[pid])
            mode = port_mode.get(pid)
            if mode:
                p_lines.append(f"interface-mode {mode}")
            if pid in port_native:
                p_lines.append(f"native-vlan-id {_resolve_vlan_token(port_native[pid])}")
            members = port_vlan_members.get(pid, [])
            if members:
                resolved = [_resolve_vlan_token(m) for m in members]
                p_lines.append("vlan members " + ",".join(resolved))
            device.interfaces.append(
                ParsedInterface(
                    raw_name=port_raw_names[pid],
                    port_id=pid,
                    description=port_descs.get(pid, ""),
                    lines=p_lines,
                )
            )

        return device

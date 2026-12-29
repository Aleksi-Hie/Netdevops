"""HPE / ArubaOS-Switch (ProCurve / Provision — 2530, 2920, 2930F, 3810M) parser."""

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

_TRUNK_DEF_RE = re.compile(
    r"^trunk\s+(\S+)\s+trk(\d+)\s+(\S+)$", re.IGNORECASE
)
_IP_MASK_RE = re.compile(
    r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)$", re.IGNORECASE
)
_DEF_ROUTE_RE = re.compile(
    r"^ip\s+(?:default-gateway|route\s+0\.0\.0\.0\s+0\.0\.0\.0)\s+(\d+\.\d+\.\d+\.\d+)$",
    re.IGNORECASE,
)
_AAA_DOT1X_RE = re.compile(
    r"^aaa\s+port-access\s+authenticator\s+(\S+)$", re.IGNORECASE
)
_AAA_MAC_RE = re.compile(
    r"^aaa\s+port-access\s+mac-based\s+(\S+)$", re.IGNORECASE
)
_TRK_TOKEN_RE = re.compile(r"^trk(\d+)$", re.IGNORECASE)


def _unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text[1:-1]
    return text


def _normalize_procurve_port(token: str) -> str | None:
    """Normalize ProCurve port names to 1-based 'stack/slot/port'.

    Examples: '1' -> '1/1/1', '1/24' -> '1/1/24', '2/5' -> '2/1/5', 'A1' -> '1/1/1', 'B2' -> '1/2/2'.
    """
    token = token.strip()
    if token.isdigit():
        return f"1/1/{int(token)}"
    m_stack = re.match(r"^(\d+)/(\d+)$", token)
    if m_stack:
        return f"{int(m_stack.group(1))}/1/{int(m_stack.group(2))}"
    m_mod = re.match(r"^([A-Za-z])(\d+)$", token)
    if m_mod:
        slot = ord(m_mod.group(1).upper()) - ord("A") + 1
        return f"1/{slot}/{int(m_mod.group(2))}"
    return None


def _expand_port_list(spec: str) -> list[str]:
    """Expand ProCurve port lists like '1-3,5,trk1' or '1/1-1/3,1/24'."""
    result: list[str] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            if start_s.isdigit() and end_s.isdigit():
                for p in expand_bounded_range(int(start_s), int(end_s), 1, MAX_PORT_NUM):
                    result.append(str(p))
            else:
                m1 = re.match(r"^(\d+/|[A-Za-z])(\d+)$", start_s)
                m2 = re.match(r"^(\d+/|[A-Za-z])?(\d+)$", end_s)
                if m1 and m2:
                    prefix = m1.group(1)
                    for p in expand_bounded_range(int(m1.group(2)), int(m2.group(2)), 1, MAX_PORT_NUM):
                        result.append(f"{prefix}{p}")
        else:
            result.append(part)
    return result


@register_parser("aruba_procurve")
class ArubaProCurveParser(BaseVendorParser):
    """Parser for HPE / ArubaOS-Switch (ProCurve / Provision) configs."""

    def parse_raw(self, config_text: str) -> ParsedRawDevice:
        device = ParsedRawDevice()
        default_gateway: str | None = None

        port_lines: dict[str, list[str]] = {}
        port_raw_names: dict[str, str] = {}
        port_descs: dict[str, str] = {}
        port_lag: dict[str, tuple[int, str]] = {}  # port_id -> (lag_id, lacp_mode)

        port_untagged: dict[str, int] = {}
        port_tagged: dict[str, list[int]] = {}
        lag_untagged: dict[int, int] = {}
        lag_tagged: dict[int, list[int]] = {}
        lag_lacp: dict[int, str] = {}
        lag_descs: dict[int, str] = {}

        def _ensure_port(raw_tok: str) -> str | None:
            pid = _normalize_procurve_port(raw_tok)
            if pid:
                port_raw_names.setdefault(pid, raw_tok)
                port_lines.setdefault(pid, [])
            return pid

        lines = config_text.splitlines()
        i = 0
        while i < len(lines):
            stripped = lines[i].strip()
            if not stripped or stripped.startswith(";"):
                i += 1
                continue

            if stripped.lower().startswith("hostname "):
                device.hostname = _unquote(stripped.split(None, 1)[1])
                i += 1
                continue

            m_gw = _DEF_ROUTE_RE.match(stripped)
            if m_gw:
                default_gateway = m_gw.group(1)
                i += 1
                continue

            # Global LAG definition: "trunk 25-26 trk1 lacp"
            m_trk = _TRUNK_DEF_RE.match(stripped)
            if m_trk:
                members = _expand_port_list(m_trk.group(1))
                lag_id = int(m_trk.group(2))
                mode = m_trk.group(3).lower()
                lag_lacp[lag_id] = mode
                for tok in members:
                    pid = _ensure_port(tok)
                    if pid:
                        port_lag[pid] = (lag_id, mode)
                i += 1
                continue

            # Global 802.1X / MAC-auth port assignments
            m_dot1x = _AAA_DOT1X_RE.match(stripped)
            if m_dot1x and m_dot1x.group(1).lower() != "active":
                for tok in _expand_port_list(m_dot1x.group(1)):
                    pid = _ensure_port(tok)
                    if pid:
                        port_lines[pid].append("aaa port-access authenticator")
                i += 1
                continue

            m_mac = _AAA_MAC_RE.match(stripped)
            if m_mac and m_mac.group(1).lower() != "active":
                for tok in _expand_port_list(m_mac.group(1)):
                    pid = _ensure_port(tok)
                    if pid:
                        port_lines[pid].append("aaa port-access mac-based")
                i += 1
                continue

            # VLAN block: "vlan 10" ... "exit"
            m_vlan = re.match(r"^vlan\s+(\d+)$", stripped, re.IGNORECASE)
            if m_vlan:
                vid = int(m_vlan.group(1))
                vname = ""
                svi_ip: str | None = None
                i += 1
                while i < len(lines):
                    vl = lines[i].strip()
                    i += 1
                    if vl.lower() == "exit":
                        break
                    if vl.lower().startswith("name "):
                        vname = _unquote(vl.split(None, 1)[1])
                    elif vl.lower().startswith("untagged "):
                        for tok in _expand_port_list(vl.split(None, 1)[1]):
                            m_t = _TRK_TOKEN_RE.match(tok)
                            if m_t:
                                lag_untagged[int(m_t.group(1))] = vid
                            else:
                                pid = _ensure_port(tok)
                                if pid:
                                    port_untagged[pid] = vid
                    elif vl.lower().startswith("tagged "):
                        for tok in _expand_port_list(vl.split(None, 1)[1]):
                            m_t = _TRK_TOKEN_RE.match(tok)
                            if m_t:
                                lag_tagged.setdefault(int(m_t.group(1)), []).append(vid)
                            else:
                                pid = _ensure_port(tok)
                                if pid:
                                    port_tagged.setdefault(pid, []).append(vid)
                    else:
                        m_ip = _IP_MASK_RE.match(vl)
                        if m_ip:
                            svi_ip = str(
                                ipaddress.IPv4Interface(f"{m_ip.group(1)}/{m_ip.group(2)}")
                            )
                device.vlans[vid] = vname
                if svi_ip:
                    device.svis.append(
                        ParsedSvi(vlan_id=vid, description=vname, enabled=True, ipv4=svi_ip)
                    )
                continue

            # Interface block: "interface 1" or "interface trk1" ... "exit"
            if stripped.lower().startswith("interface "):
                raw_name = stripped.split(None, 1)[1].strip()
                block: list[str] = []
                i += 1
                while i < len(lines):
                    bl = lines[i].strip()
                    i += 1
                    if bl.lower() == "exit":
                        break
                    if bl:
                        block.append(bl)

                m_t = _TRK_TOKEN_RE.match(raw_name)
                if m_t:
                    lag_id = int(m_t.group(1))
                    for bl in block:
                        if bl.lower().startswith("name "):
                            lag_descs[lag_id] = _unquote(bl.split(None, 1)[1])
                    continue

                pid = _ensure_port(raw_name)
                if pid:
                    for bl in block:
                        if bl.lower().startswith("name "):
                            port_descs[pid] = _unquote(bl.split(None, 1)[1])
                        else:
                            port_lines[pid].append(bl)
                continue

            i += 1

        # Build LAGs
        for lag_id in sorted(lag_lacp.keys()):
            lines_out: list[str] = []
            untag = lag_untagged.get(lag_id)
            tags = sorted(set(lag_tagged.get(lag_id, [])))
            all_vlans = sorted(set(([untag] if untag else []) + tags))
            if tags:
                lines_out.append("mode trunk")
                if untag:
                    lines_out.append(f"untagged vlan {untag}")
                lines_out.append(
                    "allowed vlans " + ",".join(str(v) for v in all_vlans)
                )
            elif untag:
                lines_out.append(f"untagged vlan {untag}")

            device.lags.append(
                ParsedLag(
                    lag_id=lag_id,
                    raw_name=f"trk{lag_id}",
                    description=lag_descs.get(lag_id, ""),
                    lacp_mode_raw=lag_lacp[lag_id],
                    lines=lines_out,
                )
            )

        # Build physical interfaces
        for pid in sorted(
            port_lines.keys(), key=lambda s: tuple(int(x) for x in s.split("/"))
        ):
            if pid in port_lag:
                lag_id, lacp_mode = port_lag[pid]
                device.interfaces.append(
                    ParsedInterface(
                        raw_name=port_raw_names[pid],
                        port_id=pid,
                        description=port_descs.get(pid, ""),
                        lag_id=lag_id,
                        lacp_mode_raw=lacp_mode,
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

"""Alcatel-Lucent OmniSwitch (AOS 6 / AOS 8 — OS6350, OS6450, OS6860) parser."""

from __future__ import annotations

import ipaddress
import re

from .base import (
    BaseVendorParser,
    ParsedInterface,
    ParsedLag,
    ParsedRawDevice,
    ParsedSvi,
    register_parser,
)


def _unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text[1:-1]
    return text


def _normalize_alcatel_port(raw_tok: str) -> str | None:
    """Normalize OmniSwitch port names ('1/1/1' -> '1/1/1', AOS 6 '1/1' -> '1/1/1')."""
    raw_tok = raw_tok.strip()
    m3 = re.match(r"^(\d+)/(\d+)/(\d+)$", raw_tok)
    if m3:
        return f"{int(m3.group(1))}/{int(m3.group(2))}/{int(m3.group(3))}"
    m2 = re.match(r"^(\d+)/(\d+)$", raw_tok)
    if m2:
        return f"1/{int(m2.group(1))}/{int(m2.group(2))}"
    return None


@register_parser("alcatel_aos")
class AlcatelAosParser(BaseVendorParser):
    """Parser for Alcatel-Lucent OmniSwitch AOS 6 / AOS 8 configurations."""

    def parse_raw(self, config_text: str) -> ParsedRawDevice:
        device = ParsedRawDevice()
        default_gateway: str | None = None

        port_lines: dict[str, list[str]] = {}
        port_raw_names: dict[str, str] = {}
        port_descs: dict[str, str] = {}
        port_lag: dict[str, tuple[int, str]] = {}
        port_untagged: dict[str, int] = {}
        port_tagged: dict[str, list[int]] = {}

        lag_lacp: dict[int, str] = {}
        lag_untagged: dict[int, int] = {}
        lag_tagged: dict[int, list[int]] = {}
        lag_descs: dict[int, str] = {}

        def _ensure_port(raw_tok: str) -> str | None:
            pid = _normalize_alcatel_port(raw_tok)
            if pid:
                port_raw_names.setdefault(pid, raw_tok)
                port_lines.setdefault(pid, [])
            return pid

        for raw_line in config_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("!"):
                continue

            # Hostname: system name "sw-alcatel-os6860"
            m = re.match(r"^system\s+name\s+(.+)$", line, re.IGNORECASE)
            if m:
                device.hostname = _unquote(m.group(1))
                continue

            # Default route: ip static-route 0.0.0.0/0 gateway 10.10.10.1
            m = re.match(
                r"^ip\s+static-route\s+0\.0\.0\.0/0\s+gateway\s+(\d+\.\d+\.\d+\.\d+)$",
                line,
                re.IGNORECASE,
            )
            if m:
                default_gateway = m.group(1)
                continue

            # VLAN definition (AOS 8: vlan 10 name "MANAGEMENT", AOS 6: vlan 10 enable name "MANAGEMENT")
            m = re.match(
                r"^vlan\s+(\d+)\s+(?:(?:enable|admin-state\s+enable)\s+)?name\s+(.+)$",
                line,
                re.IGNORECASE,
            )
            if m:
                device.vlans[int(m.group(1))] = _unquote(m.group(2))
                continue

            # Unnamed VLAN definition (e.g. "vlan 50", "vlan 50 enable", "vlan 50 admin-state enable")
            m = re.match(
                r"^vlan\s+(\d+)(?:\s+(?:enable|admin-state\s+(?:enable|disable)))?$",
                line,
                re.IGNORECASE,
            )
            if m:
                device.vlans.setdefault(int(m.group(1)), "")
                continue

            # SVI: ip interface "MANAGEMENT" address 10.10.10.9 mask 255.255.255.0 vlan 10
            m = re.match(
                r"^ip\s+interface\s+(\"[^\"]+\"|\S+)\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+mask\s+(\d+\.\d+\.\d+\.\d+)\s+vlan\s+(\d+)$",
                line,
                re.IGNORECASE,
            )
            if m:
                desc = _unquote(m.group(1))
                ip_cidr = str(ipaddress.IPv4Interface(f"{m.group(2)}/{m.group(3)}"))
                vid = int(m.group(4))
                device.svis.append(
                    ParsedSvi(vlan_id=vid, description=desc, enabled=True, ipv4=ip_cidr)
                )
                continue

            # LAG definition (AOS 8: linkagg lacp agg 1 size 2 ..., AOS 6: lacp linkagg 1 ...)
            m = re.match(
                r"^(?:linkagg\s+(lacp|static)\s+agg|((?:lacp|static))\s+linkagg)\s+(\d+)\b",
                line,
                re.IGNORECASE,
            )
            if m:
                mode = (m.group(1) or m.group(2) or "lacp").lower()
                lag_id = int(m.group(3))
                lag_lacp[lag_id] = mode
                continue

            # LAG member port (AOS 8: linkagg lacp port 1/1/25 actor admin-key 1)
            m = re.match(
                r"^(?:linkagg\s+(lacp|static)\s+port|(lacp|static)\s+agg)\s+(\d+/\d+(?:/\d+)?)\s+actor\s+admin-key\s+(\d+)$",
                line,
                re.IGNORECASE,
            )
            if m:
                mode = (m.group(1) or m.group(2) or "lacp").lower()
                pid = _ensure_port(m.group(3))
                lag_id = int(m.group(4))
                if pid:
                    port_lag[pid] = (lag_id, mode)
                lag_lacp.setdefault(lag_id, mode)
                continue

            # VLAN LAG membership: vlan 10 members linkagg 1 untagged|tagged
            m = re.match(
                r"^vlan\s+(\d+)\s+members\s+linkagg\s+(\d+)\s+(untagged|tagged)$",
                line,
                re.IGNORECASE,
            )
            if m:
                vid, lid, tag_type = int(m.group(1)), int(m.group(2)), m.group(3).lower()
                if tag_type == "untagged":
                    lag_untagged[lid] = vid
                else:
                    lag_tagged.setdefault(lid, []).append(vid)
                continue

            # VLAN port membership (AOS 8): vlan 105 members port 1/1/2 untagged|tagged
            m = re.match(
                r"^vlan\s+(\d+)\s+members\s+port\s+(\d+/\d+(?:/\d+)?)\s+(untagged|tagged)$",
                line,
                re.IGNORECASE,
            )
            if m:
                vid, tok, tag_type = int(m.group(1)), m.group(2), m.group(3).lower()
                pid = _ensure_port(tok)
                if pid:
                    if tag_type == "untagged":
                        port_untagged[pid] = vid
                    else:
                        port_tagged.setdefault(pid, []).append(vid)
                continue

            # VLAN port membership (AOS 6): vlan 105 port default 1/2  |  vlan 20 802.1q 1/24
            m = re.match(
                r"^vlan\s+(\d+)\s+(port\s+default|802\.1q)\s+(\d+/\d+(?:/\d+)?)$",
                line,
                re.IGNORECASE,
            )
            if m:
                vid, kind, tok = int(m.group(1)), m.group(2).lower(), m.group(3)
                pid = _ensure_port(tok)
                if pid:
                    if "default" in kind:
                        port_untagged[pid] = vid
                    else:
                        port_tagged.setdefault(pid, []).append(vid)
                continue

            # UNP / 802.1X (AOS 8: unp port 1/1/1 802.1x-authentication, AOS 6: 802.1x 1/1 direction both port-control auto)
            m = re.match(
                r"^unp\s+port\s+(\d+/\d+(?:/\d+)?)\s+(.+)$", line, re.IGNORECASE
            )
            if m:
                pid = _ensure_port(m.group(1))
                if pid:
                    port_lines[pid].append(f"unp {m.group(2).strip()}")
                continue

            m = re.match(
                r"^802\.1x\s+(\d+/\d+(?:/\d+)?)\s+(.+)$", line, re.IGNORECASE
            )
            if m:
                pid = _ensure_port(m.group(1))
                if pid:
                    port_lines[pid].append(f"802.1x {m.group(2).strip()}")
                continue

            # Interface attributes: interfaces 1/1/1 alias "Desk 901" | admin-state disable | ...
            m = re.match(
                r"^interfaces\s+(?:port\s+)?(\d+/\d+(?:/\d+)?)\s+(.+)$",
                line,
                re.IGNORECASE,
            )
            if m:
                pid = _ensure_port(m.group(1))
                rest = m.group(2).strip()
                if pid:
                    if rest.lower().startswith("alias "):
                        port_descs[pid] = _unquote(rest.split(None, 1)[1])
                    else:
                        port_lines[pid].append(rest)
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
                    raw_name=f"linkagg:{lag_id}",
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

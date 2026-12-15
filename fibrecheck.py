#!/usr/bin/env python3
"""fibrecheck - measurement report for transceivers on a point-to-point fibre path.

Both ends of the path are plugged into the measuring host. Supported HBAs:
NVIDIA/Mellanox ConnectX (mlx5_core) and Emulex LPe (lpfc). The tool reports
data only; judging it is up to the user. See README.md.

    fibrecheck                      list the pairs found on this host
    fibrecheck PORT_A PORT_B        interactive report ([r] [t] [s] [q], auto refresh -i 5)
    fibrecheck PORT_A PORT_B --once / --json
    fibrecheck --cleanup            remove a netns left over by a speed test
"""
import argparse
import glob
import json
import math
import os
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import termios
import textwrap
import time
import tty
from datetime import datetime, timezone

VERSION = "0.1.0"
NET, SCSI, FCH = "/sys/class/net", "/sys/class/scsi_host", "/sys/class/fc_host"
NETNS, IP_A, IP_B = "fibrecheck", "198.18.0.1", "198.18.0.2"  # RFC 2544 benchmark range
W = 58  # width of one port box
PARAMS = (("temp", "Temp", "°C"), ("vcc", "Vcc", "V"), ("bias", "Bias", "mA"),
          ("tx", "TX pwr", "dBm"), ("rx", "RX pwr", "dBm"))
DIGITS = {"temp": 2, "vcc": 3, "bias": 2, "tx": 2, "rx": 2}

# lpfc_xcvr_data has no thresholds, so lpfc ports get these defaults (marked *).
# Per parameter: high alarm, low alarm, high warn, low warn (TX/RX in dBm).
# Read from real modules on dolores01, 2026-12-15:
#   8G SW: Brocade 57-1000117-01 (qla2xxx sfp attribute)
#   16G SW: HP/Brocade QK724A (mlx5, ethtool -m)
DEFAULT_THR = {
    8: {"temp": (90, -10, 85, -5), "vcc": (3.7, 2.9, 3.6, 3.0), "bias": (17, 1, 14, 2),
        "tx": (-2.0, -9.0, -2.5, -8.0), "rx": (1.0, -20.0, 0.0, -18.0)},
    16: {"temp": (85, -5, 75, 0), "vcc": (3.6, 3.0, 3.46, 3.13), "bias": (12, 2.5, 11.5, 2.0),
         "tx": (1.0, -9.0, -1.0, -6.0), "rx": (1.0, -15.0, -1.0, -15.0)},
}
FC_BAUD = {"1 Gbit": 1.0625e9, "2 Gbit": 2.125e9, "4 Gbit": 4.25e9, "8 Gbit": 8.5e9,
           "16 Gbit": 14.025e9, "32 Gbit": 28.05e9}
FC_CNT = (("link_failure_count", "link_fail"), ("loss_of_sync_count", "loss_sync"),
          ("loss_of_signal_count", "loss_sig"), ("prim_seq_protocol_err_count", "prim_seq"),
          ("invalid_tx_word_count", "inv_tx_word"), ("invalid_crc_count", "inv_crc"),
          ("error_frames", "err_frames"))
MLX5_CNT = ("link_down_events_phy", "rx_symbol_err_phy", "rx_pcs_symbol_err_phy",
            "rx_crc_errors_phy", "rx_corrected_bits_phy")

# SFF-8472 page A0h codes (subset)
CONNECTOR = {0x01: "SC", 0x07: "LC", 0x0B: "optical pigtail", 0x21: "copper pigtail", 0x22: "RJ45"}
ENCODING = {1: "8B/10B", 3: "NRZ", 5: "SONET", 6: "64B/66B", 7: "256B/257B"}
ETH = ((3, 4, "10GBASE-SR"), (3, 5, "10GBASE-LR"), (3, 6, "10GBASE-LRM"), (3, 7, "10GBASE-ER"),
       (6, 0, "1000BASE-SX"), (6, 1, "1000BASE-LX"), (6, 3, "1000BASE-T"))
ETH_EXT = {0x02: "25GBASE-SR", 0x03: "25GBASE-LR", 0x04: "25GBASE-ER"}
FC_SPEED = ((3, 32), (5, 16), (7, 10), (6, 8), (4, 4), (2, 2), (0, 1))  # byte 10 bit -> GFC
FLAG_NAMES = ("temp_hi", "temp_lo", "vcc_hi", "vcc_lo", "bias_hi", "bias_lo",
              "tx_hi", "tx_lo", "rx_hi", "rx_lo")
COLOR = sys.stdout.isatty()


# ---------------------------------------------------------------- helpers
def rd(path, default=""):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return default


def run(cmd, netns=None, binary=False, check=False):
    if netns:
        cmd = ["ip", "netns", "exec", netns] + cmd
    r = subprocess.run(cmd, capture_output=True, text=not binary)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stderr.strip()}")
    return r.stdout if r.returncode == 0 else (b"" if binary else "")


def num(s):
    try:
        return int(s, 0)
    except (TypeError, ValueError):
        return None


def dbm(mw):
    return 10 * math.log10(mw) if mw and mw > 0 else None


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def wwpn(s):
    s = s[2:] if s.startswith("0x") else s
    return ":".join(s[i:i + 2] for i in range(0, len(s), 2))


def pci_of(path):
    bdf = [p for p in os.path.realpath(path).split("/")
           if re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.\d", p)]
    return bdf[-1] if bdf else "?"


def c(s, code):
    return f"\x1b[{code}m{s}\x1b[0m" if COLOR else s


# ---------------------------------------------------------------- SFF-8472
def parse_sff8472(e):
    """Decode SFP pages A0h (e[:256]) and A2h (e[256:512]); return module, dom, thr, flags."""
    if len(e) < 256:
        return {"present": False}, None, None, None
    if e[0] != 0x03:
        return {"present": True, "supported": False, "id": hex(e[0])}, None, None, None
    a = e[:256]
    txt = lambda x, y: a[x:y].decode("ascii", "replace").strip()  # noqa: E731
    reach = [f"{n} {v}" for n, v in (
        ("SMF", f"{a[14]}km" if a[14] else f"{a[15] * 100}m" if a[15] else ""),
        ("OM4", f"{a[18] * 10}m" if a[18] and not a[8] & 0x0C else ""),
        ("OM3", f"{a[19] * 10}m" if a[19] else ""), ("OM2", f"{a[16] * 10}m" if a[16] else ""),
        ("OM1", f"{a[17] * 10}m" if a[17] else "")) if v]
    m = {"present": True, "supported": True, "type": "SFP", "vendor": txt(20, 36),
         "oui": a[37:40].hex(":"), "pn": txt(40, 56), "rev": txt(56, 60), "sn": txt(68, 84),
         "date": f"20{txt(84, 86)}-{txt(86, 88)}-{txt(88, 90)}",
         "connector": CONNECTOR.get(a[2], hex(a[2])), "wavelength": a[60] << 8 | a[61],
         "eth": [n for byte, bit, n in ETH if a[byte] >> bit & 1] + (
             [ETH_EXT[a[36]]] if a[36] in ETH_EXT else []),
         "fc_gb": [g for bit, g in FC_SPEED if a[10] >> bit & 1],
         "encoding": ENCODING.get(a[11], hex(a[11])),
         "br_gbd": a[12] / 10 if a[12] != 0xFF else a[66] * 0.25, "reach": reach,
         "cc_base": sum(a[0:63]) & 0xFF == a[63], "cc_ext": sum(a[64:95]) & 0xFF == a[95],
         "ddm": bool(a[92] & 0x40), "ext_cal": bool(a[92] & 0x10), "eeprom": e.hex()}
    if not m["ddm"] or len(e) < 512:
        return m, None, None, None
    b = e[256:512]
    u16 = lambda o: b[o] << 8 | b[o + 1]  # noqa: E731
    s16 = lambda o: struct.unpack(">h", b[o:o + 2])[0]  # noqa: E731

    def cal(raw, slope, offset):  # external calibration, SFF-8472 section 9
        return raw * u16(slope) / 256 + s16(offset) if m["ext_cal"] else raw

    def rxcal(raw):
        if not m["ext_cal"]:
            return raw
        return sum(struct.unpack(">f", b[56 + 4 * (4 - k):60 + 4 * (4 - k)])[0] * raw ** k
                   for k in range(5))

    conv = {"temp": lambda o: cal(s16(o), 84, 86) / 256, "vcc": lambda o: cal(u16(o), 88, 90) * 1e-4,
            "bias": lambda o: cal(u16(o), 76, 78) * 2e-3, "tx": lambda o: cal(u16(o), 80, 82) * 1e-4,
            "rx": lambda o: rxcal(u16(o)) * 1e-4}
    thr_off = {"temp": 0, "vcc": 8, "bias": 16, "tx": 24, "rx": 32}
    dom = {k: conv[k](96 + 2 * i) for i, k in enumerate(conv)}
    thr = {k: tuple(conv[k](thr_off[k] + 2 * i) for i in range(4)) for k in conv}

    def bits(o):
        v = u16(o)
        return [n for i, n in enumerate(FLAG_NAMES) if v >> (15 - i) & 1]

    st, has_flags = b[110], bool(a[93] & 0x80)
    flags = {"los": st >> 1 & 1, "tx_fault": st >> 2 & 1, "tx_disable": (st >> 7 | st >> 6) & 1,
             "alarms": bits(112) if has_flags else None, "warnings": bits(116) if has_flags else None}
    return m, dom, thr, flags


# ---------------------------------------------------------------- lpfc_xcvr_data
def parse_lpfc_xcvr(text):
    """Decode /sys/class/scsi_host/hostN/lpfc_xcvr_data; return module, dom."""
    f = {k.strip(): v.strip() for k, v in (ln.split(":", 1) for ln in text.splitlines() if ":" in ln)}
    if not f.get("VendorName"):
        return {"present": False}, None
    d = f.get("DateCode", "")
    m = {"present": True, "supported": True, "type": "SFP" if f.get("Identifier") == "3h" else
         f.get("Identifier"), "vendor": f["VendorName"], "oui": f.get("VendorOUI", "").replace("-", ":"),
         "pn": f.get("VendorPN", ""), "rev": f.get("VendorRev", ""), "sn": f.get("VendorSN", ""),
         "date": f"20{d[0:2]}-{d[2:4]}-{d[4:6]}" if len(d) >= 6 else d,
         "connector": CONNECTOR.get(num("0x" + f.get("Connector", "0").rstrip("h")) or 0, "?"),
         "wavelength": num(re.sub(r"\D", "", f.get("Wavelength", ""))) or 0, "eth": [],
         "fc_gb": sorted((int(x) for x in re.findall(r"\d+", f.get("Speeds", ""))), reverse=True)}
    try:
        hx = lambda k: int(f[k].split()[0].lstrip("x"), 16)  # noqa: E731
        t = hx("Temperature")
        dom = {"temp": (t - 0x10000 if t & 0x8000 else t) / 256, "vcc": hx("Vcc") * 1e-4,
               "bias": hx("TxBiasCurrent") * 2e-3, "tx": hx("TxPower") * 1e-4, "rx": hx("RxPower") * 1e-4}
    except (KeyError, ValueError, IndexError):
        dom = None
    return m, dom


def default_thr(m):
    top = max(m.get("fc_gb") or [0])
    cls = 8 if 0 < top <= 8 else 16 if 8 < top <= 16 else None
    if m.get("wavelength") != 850 or cls is None:
        return None
    t = DEFAULT_THR[cls]
    return {k: tuple(10 ** (x / 10) for x in v) if k in ("tx", "rx") else v for k, v in t.items()}


# ---------------------------------------------------------------- ports
def mlx5_ports():
    return sorted(n for n in os.listdir(NET)
                  if os.path.basename(os.path.realpath(f"{NET}/{n}/device/driver")) == "mlx5_core"
                  and not rd(f"{NET}/{n}/phys_port_name").startswith("pf"))


def lpfc_hosts():
    return sorted((h for h in os.listdir(SCSI) if rd(f"{SCSI}/{h}/proc_name") == "lpfc"
                   and os.path.isdir(f"{FCH}/{h}")), key=lambda h: int(h[4:]))


def fc_peers(h):
    return [wwpn(rd(f"{r}/port_name")) for r in glob.glob(f"/sys/class/fc_remote_ports/rport-{h[4:]}:*")
            if rd(f"{r}/port_state") == "Online"]


def speeds_txt(gbits):
    return "/".join(str(g) for g in sorted(set(gbits), reverse=True)) + "G" if gbits else "—"


def read_mlx5(dev):
    p = {"name": dev, "driver": "mlx5_core", "pci": pci_of(f"{NET}/{dev}/device"),
         "label": rd(f"{NET}/{dev}/phys_port_name"), "id": rd(f"{NET}/{dev}/address")}
    info = dict(ln.split(": ", 1) for ln in run(["ethtool", "-i", dev]).splitlines() if ": " in ln)
    lsp = dict(ln.split(":\t", 1) for ln in run(["lspci", "-vmm", "-s", p["pci"]]).splitlines() if ":\t" in ln)
    p["hba"] = (re.findall(r"\[(.+?)\]", lsp.get("Device", "")) or ["ConnectX"])[-1]
    p["fw"] = info.get("firmware-version", "?").split()[0]
    et = run(["ethtool", dev])
    modes = re.search(r"Supported link modes:(.*?)\n\s*Supported pause", et, re.S)
    autoneg = (re.findall(r"^\s*Auto-negotiation: (\w+)", et, re.M) or ["?"])[0]
    speed, state = num(rd(f"{NET}/{dev}/speed")), rd(f"{NET}/{dev}/operstate")
    p["link"] = {"up": state == "up", "state": state, "autoneg": autoneg,
                 "speed": f"{speed // 1000} Gbit" if speed and speed > 0 else None,
                 "capable": sorted({int(x) // 1000 for x in re.findall(r"(\d+)base", modes.group(1))}
                                   if modes else [], reverse=True)}
    m, dom, thr, flags = parse_sff8472(run(["ethtool", "-m", dev, "raw", "on"], binary=True))
    s = dict(re.findall(r"^\s*(\S+): (\d+)$", run(["ethtool", "-S", dev]), re.M))
    p.update(module=m, dom=dom, thr=thr, thr_default=False, flags=flags,
             counters={k[:-4]: int(s[k]) for k in MLX5_CNT if k in s})
    master = os.path.realpath(f"{NET}/{dev}/master") if os.path.exists(f"{NET}/{dev}/master") else None
    addrs = [a for i in json.loads(run(["ip", "-j", "addr", "show", "dev", dev]) or "[]")
             for a in i.get("addr_info", []) if a.get("scope") != "link"]
    p["busy"] = bool(master or addrs)
    p["admin_up"] = bool((num(rd(f"{NET}/{dev}/flags")) or 0) & 1)
    p["config"] = [w for ok, w in (
        (p["admin_up"], "interface is administratively down"),
        (autoneg == "on", f"auto-negotiation is {autoneg} (expected on)"),
        (not master, f"is enslaved to {os.path.basename(master or '')}"),
        (not addrs, "has an IP address")) if not ok]
    return p


def read_lpfc(h):
    s, f = f"{SCSI}/{h}", f"{FCH}/{h}"
    state = rd(f"{f}/port_state")
    p = {"name": h, "driver": "lpfc", "pci": pci_of(f"{s}/device"), "label": "port " + rd(f"{s}/portnum", "?"),
         "id": wwpn(rd(f"{f}/port_name")), "hba": rd(f"{s}/modelname"), "fw": rd(f"{s}/fwrev").split(",")[0].split(" (")[0],
         "link": {"up": state == "Online", "state": state, "speed": rd(f"{f}/speed") if state == "Online" else None,
                  "capable": sorted((int(x) for x in re.findall(r"(\d+) Gbit", rd(f"{f}/supported_speeds"))),
                                    reverse=True)},
         "peers": fc_peers(h), "flags": None, "busy": False, "admin_up": True,
         "seconds": num(rd(f"{f}/statistics/seconds_since_last_reset"))}
    m, dom = parse_lpfc_xcvr(rd(f"{s}/lpfc_xcvr_data"))
    thr = default_thr(m) if m.get("present") else None
    cnt = {}
    for key, short in FC_CNT:
        v = num(rd(f"{f}/statistics/{key}"))
        cnt[short] = None if v in (2 ** 64 - 1, 2 ** 32 - 1) else v
    p.update(module=m, dom=dom, thr=thr, thr_default=thr is not None, counters=cnt)
    topo, lspeed = num(rd(f"{s}/lpfc_topology")), num(rd(f"{s}/lpfc_link_speed"))
    p["config"] = [w for ok, w in (
        (topo == 2, f"lpfc_topology={topo} (expected 2 = pt2pt)"),
        (lspeed == 0, f"lpfc_link_speed={lspeed} (fixed; expected 0 = auto)")) if not ok]
    return p


def read_port(name):
    if name in lpfc_hosts():
        return read_lpfc(name)
    if name in mlx5_ports():
        return read_mlx5(name)
    raise SystemExit(f"{name}: not a ConnectX (mlx5_core) netdev or Emulex (lpfc) SCSI host")


def read_dom(p, netns=None):
    if p["driver"] == "lpfc":
        return parse_lpfc_xcvr(rd(f"{SCSI}/{p['name']}/lpfc_xcvr_data"))[1]
    return parse_sff8472(run(["ethtool", "-m", p["name"], "raw", "on"], netns, binary=True))[1]


def find_pairs():
    pairs, cards = [], {}
    for d in mlx5_ports():
        cards.setdefault(pci_of(f"{NET}/{d}/device").rsplit(".", 1)[0], []).append(d)
    pairs += [(v[0], v[1], "both ports of one ConnectX card") for v in cards.values() if len(v) >= 2]
    hosts = {h: wwpn(rd(f"{FCH}/{h}/port_name")) for h in lpfc_hosts()}
    by_wwpn = {w: h for h, w in hosts.items()}
    for h in hosts:
        for peer in fc_peers(h):
            o = by_wwpn.get(peer)
            if not o:
                pairs.append((h, peer, "far end not supported (not lpfc)"))
            elif int(h[4:]) < int(o[4:]):
                pairs.append((h, o, "rport match"))
    return pairs


# ---------------------------------------------------------------- speed test
def cleanup(a=None, b=None, b_up=False, a_up=True):
    run(["ip", "netns", "del", NETNS])
    if a:
        run(["ip", "addr", "del", f"{IP_A}/30", "dev", a])
        if not a_up:
            run(["ip", "link", "set", a, "down"])
    for _ in range(50):  # a physical netdev returns to the host netns when the netns goes away
        if not b or os.path.exists(f"{NET}/{b}"):
            break
        time.sleep(0.1)
    if b and b_up:
        run(["ip", "link", "set", b, "up"])


def iperf_pair(a, b, duration, sample):
    if a["busy"] or b["busy"]:
        return {"skipped": "a port has an IP address or a master; moving it to a netns would disrupt the host"}
    if not shutil.which("iperf3"):
        return {"skipped": "iperf3 is not installed"}
    A, B, srv = a["name"], b["name"], None
    try:
        run(["ip", "netns", "add", NETNS], check=True)
        run(["ip", "link", "set", B, "netns", NETNS], check=True)
        run(["ip", "addr", "add", f"{IP_A}/30", "dev", A], check=True)
        run(["ip", "link", "set", A, "up"], check=True)
        for cmd in (["ip", "addr", "add", f"{IP_B}/30", "dev", B], ["ip", "link", "set", B, "up"],
                    ["ip", "link", "set", "lo", "up"]):
            run(cmd, NETNS, check=True)
        for _ in range(30):
            if rd(f"{NET}/{A}/operstate") == "up" and run(["cat", f"{NET}/{B}/operstate"], NETNS).strip() == "up":
                break
            time.sleep(0.5)
        else:
            return {"skipped": "link did not come up within 15 s"}
        srv = subprocess.Popen(["ip", "netns", "exec", NETNS, "iperf3", "-s", "-B", IP_B],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        out = {"path": "proven by traffic", "link": f"{num(rd(f'{NET}/{A}/speed')) or '?'} Mb/s"}
        for label, extra in (("A→B", []), ("B→A", ["-R"])):
            cli = subprocess.Popen(["iperf3", "-c", IP_B, "-B", IP_A, "-P", "4", "-J",
                                    "-t", str(max(1, duration // 2))] + extra,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            while True:
                try:
                    res = json.loads(cli.communicate(timeout=2)[0] or "{}").get("end", {})
                    break
                except subprocess.TimeoutExpired:
                    sample(B_netns=NETNS)
            out[label] = {"gbps": round(res.get("sum_received", {}).get("bits_per_second", 0) / 1e9, 3),
                          "retransmits": res.get("sum_sent", {}).get("retransmits")}
        return out
    finally:
        if srv:
            srv.terminate()
            srv.wait(5)
        cleanup(A, B, b["admin_up"], a["admin_up"])


def speed_test(a, b, duration, say=print):
    a, b = read_port(a["name"]), read_port(b["name"])  # fresh counters as the baseline
    t0, samples = time.time(), {"A": [], "B": []}

    def sample(B_netns=None):
        for tag, p, ns in (("A", a, None), ("B", b, B_netns)):
            d = read_dom(p, ns)
            if d:
                samples[tag].append(d)

    res = {"time": now(), "duration_s": duration}
    say(f"speed test running for about {duration} s ...")
    if a["driver"] == "mlx5_core":
        res["throughput"] = iperf_pair(a, b, duration, sample)
    else:
        end = time.time() + duration
        while time.time() < end:
            sample()
            time.sleep(2)
    a2, b2 = read_port(a["name"]), read_port(b["name"])
    res["elapsed_s"] = round(time.time() - t0, 1)
    res["delta"] ={tag: {k: y[k] - x[k] for k in x if x[k] is not None and y.get(k) is not None}
                    for tag, x, y in (("A", a["counters"], a2["counters"]), ("B", b["counters"], b2["counters"]))}
    res["dom"] = {tag: {k: [dbm(f([s[k] for s in v])) for f in (min, lambda x: sum(x) / len(x), max)]
                        for k in ("tx", "rx")} for tag, v in samples.items() if v}
    if a["driver"] == "lpfc":
        res["ber"] = {}
        for tag, p in (("A", a2), ("B", b2)):
            bits, n = FC_BAUD.get(p["link"]["speed"] or "", 0) * res["elapsed_s"], res["delta"][tag].get("inv_tx_word")
            if bits and n is not None:
                res["ber"][tag] = {"bits": bits, "invalid_words": n,
                                   "ber": f"< {3 / bits:.1e} (0 errors, 95 %)" if n == 0 else f">= {n / bits:.1e}"}
    return res, a2, b2


# ---------------------------------------------------------------- rendering
def vis(s):
    return len(re.sub(r"\x1b\[[0-9;]*m", "", s))


def box(title, lines, w):
    top = f"┌ {title} "
    out = [top + "─" * max(0, w - vis(top) - 1) + "┐"]
    for ln in lines:
        if ln == "-":
            out.append("├" + "─" * (w - 2) + "┤")
            continue
        parts = [ln] if vis(ln) <= w - 4 or "\x1b" in ln else textwrap.wrap(ln, w - 4, subsequent_indent="  ")
        out += ["│ " + p + " " * (w - 4 - vis(p)) + " │" for p in parts]
    return out + ["└" + "─" * (w - 2) + "┘"]


def fmt(k, v, digits=None):
    digits = DIGITS[k] if digits is None else digits
    if v is None:
        return "—"
    if k in ("tx", "rx"):
        d = dbm(v)
        return "<-40" if d is None or d < -40 else f"{d:.{digits}f}"
    return f"{v:.{digits}f}"


def cond(v, t):
    if v is None or t is None:
        return "n/a"
    if v > t[0] or v < t[1]:
        return c("ALARM", "31;1")
    if v > t[2] or v < t[3]:
        return c("WARN", "33;1")
    return "OK"


def port_box(tag, p, w):
    m, star = p["module"], "*" if p["thr_default"] else ""
    lines = [f"{p['hba']} · fw {p['fw']} · {p['id']}"]
    if not m.get("present"):
        lines.append("no module")
    elif not m.get("supported"):
        lines.append(f"unsupported module type (identifier {m.get('id')}), v1 supports SFP only")
    else:
        types = m["eth"] + ([f"FC {speeds_txt(m['fc_gb'])}"] if m["fc_gb"] else [])
        lines.append(f"{m['vendor']} {m['pn']} rev {m['rev']} · SN {m['sn']}")
        lines.append(" · ".join(x for x in (m["type"], m["connector"], f"{m['wavelength']} nm",
                                            ", ".join(types), m["date"]) if x))
        if "eeprom" in m:
            lines.append(" · ".join(x for x in (f"{m['encoding']} {m['br_gbd']:.1f} GBd",
                                                " ".join(m["reach"])) if x))
            lines.append("SFF-8472 · " + ("CC ok" if m["cc_base"] and m["cc_ext"] else "CC mismatch") + " · " +
                         ("no DDM" if not m["ddm"] else "DDM ext cal" if m["ext_cal"] else "DDM int cal"))
    lines += ["-", f"{'':<7}{'Val':>8} {'Unit':<4}{'Mod warn':>13}{'Mod alarm':>13}  Cond"]
    dom, thr = p["dom"] or {}, p["thr"] or {}
    for k, name, unit in PARAMS:
        t, dg = thr.get(k), 2 if k == "vcc" else 1
        warn = f"{fmt(k, t[3], dg)}…{fmt(k, t[2], dg)}{star}" if t else "—"
        alarm = f"{fmt(k, t[1], dg)}…{fmt(k, t[0], dg)}{star}" if t else "—"
        lines.append(f"{name:<7}{fmt(k, dom.get(k)):>8} {unit:<4}{warn:>13}{alarm:>13}  {cond(dom.get(k), t)}")
    lines.append("-")
    f = p["flags"]
    if f:
        lines.append(f"LOS {f['los']} · TX_FAULT {f['tx_fault']} · TX_DISABLE {f['tx_disable']}")
        if f["alarms"] is not None:
            lines.append(f"alarms {' '.join(f['alarms']) or 'none'} · warnings {' '.join(f['warnings']) or 'none'}")
    lines.append(" · ".join(f"{k} {'n/a' if v is None else v}" for k, v in p["counters"].items()))
    return box(f"{tag} · {p['name']} · {p['pci']} · {p['label']}", lines, w)


def path_lines(a, b, test):
    la, lb = a["link"], b["link"]
    mod = lambda p: ", ".join(p["module"].get("eth", []) + (  # noqa: E731
        [f"FC {speeds_txt(p['module']['fc_gb'])}"] if p["module"].get("fc_gb") else [])) or "—"
    if a["driver"] == "lpfc":
        proof = ("proven (each port sees the other's WWPN)" if b["id"] in a.get("peers", [])
                 and a["id"] in b.get("peers", []) else "NOT proven (no rport match)")
    elif test and test.get("throughput", {}).get("path"):
        proof = "proven (speed test traffic)"
    else:
        proof = "assumed (" + ("both ports on one card" if a["pci"][:-1] == b["pci"][:-1] else "user input") + ")"
    da, db = a["dom"] or {}, b["dom"] or {}

    def loss(src, dst):
        t, r = dbm(src.get("tx")), dbm(dst.get("rx"))
        return f"{t - r:+.2f} dB" if t is not None and r is not None else "n/a"

    def light(rx_port):
        if rx_port["flags"]:
            return "no (LOS)" if rx_port["flags"]["los"] else "yes (no LOS)"
        return "yes (link up)" if rx_port["link"]["up"] else "n/a (no LOS flag via lpfc, see RX)"

    lines = [
        f"Link      A {la['state']} {la['speed'] or ''} · B {lb['state']} {lb['speed'] or ''}",
        f"Capable   module A {mod(a)} · module B {mod(b)} · port A {speeds_txt(la['capable'])} · "
        f"port B {speeds_txt(lb['capable'])}",
        f"Peer      {proof}",
        f"Loss      A→B {loss(da, db)}   B→A {loss(db, da)}   (TX − RX; DOM ±3 dB per value, uncalibrated)",
        f"Light     A→B {light(b)}   B→A {light(a)}"]
    if not test:
        return lines + ["Speed     not run · press [t]"]
    lines.append(f"Speed     test {test['time']} · {test['elapsed_s']} s")
    tp = test.get("throughput")
    if tp:
        lines.append("  throughput " + (f"skipped: {tp['skipped']}" if "skipped" in tp else f"at link {tp['link']}: " +
                                        " · ".join(f"{d} {tp[d]['gbps']:.2f} Gbit/s (TCP retransmits {tp[d]['retransmits']})"
                                                   for d in ("A→B", "B→A"))))
    for tag in ("A", "B"):
        d = test["delta"].get(tag, {})
        lines.append(f"  Δ {tag}: " + (" · ".join(f"{k} +{v}" for k, v in d.items()) or "n/a"))
        if tag in test.get("ber", {}):
            x = test["ber"][tag]
            lines.append(f"  BER {tag} (rx): {x['invalid_words']} invalid words in {x['bits']:.2e} bits → {x['ber']}")
        if tag in test.get("dom", {}):
            lines.append(f"  DOM {tag} min/avg/max: " + " · ".join(
                f"{k} " + "/".join(f"{v:.2f}" if v is not None else "<-40" for v in test["dom"][tag][k]) + " dBm"
                for k in ("tx", "rx")))
    return lines


def render(a, b, test=None, keys=None):
    cols = shutil.get_terminal_size((2 * W + 1, 40)).columns
    wide = cols >= 2 * W + 1
    out = [f"fibrecheck {VERSION} · {socket.gethostname()} · {os.uname().release} · {now()}"]
    if keys:
        out.append(keys)
    warns = [f"{p['name']}: {w}" for p in (a, b) for w in p["config"]]
    if warns:
        out += [c(f"WARNING {w}", "33;1") for w in warns]
        out.append(c("        speed test results are probably not meaningful, see README 'Preparing the host'", "33"))
    pa, pb = port_box("A", a, W), port_box("B", b, W)
    if wide:
        pa += [" " * W] * (len(pb) - len(pa))
        pb += [" " * W] * (len(pa) - len(pb))
        out += [x + " " + y for x, y in zip(pa, pb)]
    else:
        out += pa + pb
    out += box("Path A ⇄ B · point-to-point", path_lines(a, b, test), 2 * W + 1 if wide else W)
    if a["thr_default"] or b["thr_default"]:
        out.append("* default threshold for this module class, not read from the module (lpfc exposes none)")
    return "\n".join(out)


def record(a, b, test, note=None):
    return {"tool": "fibrecheck", "version": VERSION, "time": now(), "host": socket.gethostname(),
            "kernel": os.uname().release, "note": note, "ports": {"A": a, "B": b}, "speed_test": test}


# ---------------------------------------------------------------- main
def interactive(na, nb, args):
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    tty.setcbreak(fd, termios.TCSANOW)  # whole session: keys pressed while reading are kept
    try:
        loop(na, nb, args, fd, old)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def loop(na, nb, args, fd, old):
    def ask(prompt):  # line input needs the normal terminal mode for a moment
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        try:
            return input(prompt).strip()
        finally:
            tty.setcbreak(fd, termios.TCSANOW)

    test, msg = None, ""
    keys = "[r] refresh" + (f" (auto every {args.interval:g} s)" if args.interval > 0 else "") + \
           "   [t] speed test   [s] save   [q] quit"
    t_read, (a, b) = time.time(), (read_port(na), read_port(nb))
    while True:
        sys.stdout.write("\x1b[H\x1b[2J" + render(a, b, test, keys) + ("\n" + msg if msg else "") + "\n")
        sys.stdout.flush()
        wait = max(0.1, args.interval - (time.time() - t_read)) if args.interval > 0 else None
        ready = select.select([fd], [], [], wait)[0]
        key = os.read(fd, 1).decode(errors="ignore").lower() if ready else "r"  # timeout = refresh
        msg = ""
        if key == "q":
            return
        if key == "t":
            if a["driver"] != b["driver"]:
                msg = "speed test needs two ports with the same driver"
            elif (a["config"] or b["config"]) and ask(
                    "configuration warnings present, results are probably not meaningful. continue? [y/N] "
            ).lower() != "y":
                msg = "speed test cancelled"
            else:
                test, a, b = speed_test(a, b, args.duration)
                t_read = time.time()
                continue
        elif key == "s":
            note = ask("note (Enter to skip): ") or None
            with open(args.log, "a") as f:
                f.write(json.dumps(record(a, b, test, note)) + "\n")
            msg = f"saved to {os.path.abspath(args.log)}"
            continue
        t_read, (a, b) = time.time(), (read_port(na), read_port(nb))  # [r], timeout, any other key


def main(argv=None):
    ap = argparse.ArgumentParser(description="Transceiver and point-to-point fibre path report "
                                             "(ConnectX/mlx5 and Emulex/lpfc).")
    ap.add_argument("ports", nargs="*", help="two ports: mlx5 netdev names or lpfc hosts (hostN)")
    ap.add_argument("--once", action="store_true", help="print the report once and exit")
    ap.add_argument("--json", action="store_true", help="print the record as JSON and exit")
    ap.add_argument("--log", default="fibrecheck-log.jsonl", help="file for [s] save (JSON lines)")
    ap.add_argument("-i", "--interval", type=float, default=5,
                    help="auto refresh of the interactive report in seconds (default 5, 0 = off)")
    ap.add_argument("--duration", type=int, default=60, help="speed test duration in seconds (default 60)")
    ap.add_argument("--cleanup", action="store_true", help=f"remove netns '{NETNS}' left by a speed test")
    args = ap.parse_args(argv)
    if os.geteuid() != 0:
        raise SystemExit("fibrecheck must run as root (module EEPROM access needs CAP_NET_ADMIN)")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # runs the speed test's finally/cleanup
    if args.cleanup:
        cleanup()
        print(f"netns '{NETNS}' removed (devices in it returned to the host netns)")
        return 0
    if not args.ports:
        pairs = find_pairs()
        for a, b, how in pairs:
            print(f"{a:<18} ⇄ {b:<24} {how}")
        if not pairs:
            print("no supported pairs found (mlx5_core netdevs, lpfc hosts)")
        return 0
    if len(args.ports) != 2:
        ap.error("give exactly two ports")
    if args.json or args.once or not sys.stdin.isatty():
        a, b = read_port(args.ports[0]), read_port(args.ports[1])
        print(json.dumps(record(a, b, None), indent=1) if args.json else render(a, b))
    else:
        interactive(args.ports[0], args.ports[1], args)
    return 0


if __name__ == "__main__":
    sys.exit(main())

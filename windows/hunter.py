# -*- coding: utf-8 -*-
"""
ALL-IN-ONE Proxy Hunter
  1) Telegram  MTProto proxies         -> tap to add in Telegram
  2) Telegram  SOCKS5 proxies          -> tap to add in Telegram (real SOCKS5 test)
  3) V2Ray configs (vless/vmess/trojan/ss) -> copy & import in v2rayNG / Hiddify
  4) HTTP proxies for browsers         -> real CONNECT test

Usage (Termux, VPN OFF):
  python hunter.py            -> everything
  python hunter.py tg         -> only Telegram (MTProto + SOCKS5)
  python hunter.py v2ray      -> only V2Ray
  python hunter.py web        -> only HTTP proxies

Every downloaded list is cached in ./hunter_cache, so if GitHub is blocked
later, the script still tests the last lists it got.
Standard library only.
"""
import asyncio
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from html import escape

# ====================== Settings ======================
MTPROTO_SOURCES = [
    "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/all_proxies.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/MTProtoProxy/main/mtproto.txt",
]
SOCKS_SOURCES = [
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
]
HTTP_SOURCES = [
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
]
V2RAY_SOURCES = (
    [f"https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub{i}.txt" for i in range(1, 7)]
    + [f"https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub{i}.txt" for i in range(7, 13)]
)

TG_TARGET = ("149.154.167.51", 443)   # Telegram DC2, used to verify SOCKS/HTTP really forward
TIMEOUT = 4
CONCURRENCY = 250
MAX_TEST = 3000       # max SOCKS / HTTP proxies to test per type (lists are huge)
TOP = {"mtproto": 30, "socks": 30, "http": 30, "v2ray": 150}
CACHE_DIR = "hunter_cache"
OUT_HTML = "hunter.html"
OUT_V2RAY = "v2ray_configs.txt"
# ======================================================

TG_LINK_RE = re.compile(r"(?:tg://proxy|https?://t\.me/proxy)\?[^\s\"'<>]+", re.I)
V2_RE = re.compile(r"(?:vless|vmess|trojan|ss)://[^\s\"'<>]+", re.I)
IPPORT_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b")


# ---------------- helpers ----------------
def b64decode(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def short(url):
    p = url.split("/")
    return f"{p[3]}/{p[-1]}"


def fetch(url):
    """Download with cache fallback."""
    os.makedirs(CACHE_DIR, exist_ok=True)
    cache = os.path.join(CACHE_DIR, re.sub(r"[^\w.]+", "_", url[8:]))
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=20) as r:
            text = r.read().decode("utf-8", errors="ignore")
        with open(cache, "w", encoding="utf-8") as f:
            f.write(text)
        tag = ""
    except Exception as e:
        if not os.path.exists(cache):
            raise
        with open(cache, encoding="utf-8") as f:
            text = f.read()
        tag = " (from cache)"
    if "://" not in text and not IPPORT_RE.search(text):   # base64 subscription
        try:
            text = b64decode(text).decode("utf-8", errors="ignore")
        except Exception:
            pass
    return text, tag


def gather(sources, parser):
    found = {}
    for url in sources:
        try:
            text, tag = fetch(url)
            n = 0
            for key, val in parser(text):
                if key not in found:
                    found[key] = val
                    n += 1
            print(f"     + {n:5d}  {short(url)}{tag}")
        except Exception as e:
            print(f"     x  failed: {short(url)} ({e.__class__.__name__})")
    return list(found.values())


async def run_tests(items, tester, label):
    sem = asyncio.Semaphore(CONCURRENCY)

    async def one(it):
        async with sem:
            return await tester(it)

    tasks = [asyncio.create_task(one(it)) for it in items]
    good, done = [], 0
    for coro in asyncio.as_completed(tasks):
        r = await coro
        done += 1
        if r:
            good.append(r)
        if done % 50 == 0 or done == len(tasks):
            print(f"     {label}: {done}/{len(tasks)} tested, {len(good)} OK", end="\r")
    print()
    good.sort(key=lambda x: x[-1])
    return good


async def open_conn(host, port):
    t0 = time.perf_counter()
    r, w = await asyncio.wait_for(asyncio.open_connection(host, port), TIMEOUT)
    return r, w, t0


def close(w):
    try:
        w.close()
    except Exception:
        pass


# ---------------- MTProto ----------------
def parse_mtproto(text):
    for link in TG_LINK_RE.findall(text):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(link.replace("&amp;", "&")).query)
        try:
            s, p, sec = q["server"][0].strip(), int(q["port"][0]), q["secret"][0].strip()
            yield (s, p, sec), (s, p, sec)
        except (KeyError, ValueError, IndexError):
            pass


async def test_mtproto(item):
    s, p, sec = item
    pings = []
    for _ in range(2):
        try:
            _, w, t0 = await open_conn(s, p)
            pings.append((time.perf_counter() - t0) * 1000)
            close(w)
        except Exception:
            return None
    return item, sum(pings) / 2


# ---------------- SOCKS5 (real handshake + CONNECT to Telegram) ----------------
def parse_ipport(text):
    for ip, port in IPPORT_RE.findall(text):
        p = int(port)
        if 0 < p < 65536:
            yield (ip, p), (ip, p)


async def test_socks(item):
    ip, port = item
    w = None
    try:
        r, w, t0 = await open_conn(ip, port)
        w.write(b"\x05\x01\x00")
        await w.drain()
        if await asyncio.wait_for(r.readexactly(2), TIMEOUT) != b"\x05\x00":
            return None
        h, hp = TG_TARGET
        w.write(b"\x05\x01\x00\x01" + bytes(map(int, h.split("."))) + hp.to_bytes(2, "big"))
        await w.drain()
        rep = await asyncio.wait_for(r.readexactly(4), TIMEOUT)
        if rep[1] != 0:
            return None
        return item, (time.perf_counter() - t0) * 1000
    except Exception:
        return None
    finally:
        if w:
            close(w)


# ---------------- HTTP (real CONNECT to Telegram) ----------------
async def test_http(item):
    ip, port = item
    w = None
    try:
        r, w, t0 = await open_conn(ip, port)
        h, hp = TG_TARGET
        w.write(f"CONNECT {h}:{hp} HTTP/1.1\r\nHost: {h}:{hp}\r\n\r\n".encode())
        await w.drain()
        line = await asyncio.wait_for(r.readline(), TIMEOUT)
        if b" 200" not in line:
            return None
        return item, (time.perf_counter() - t0) * 1000
    except Exception:
        return None
    finally:
        if w:
            close(w)


# ---------------- V2Ray ----------------
def v2_host_port(link):
    try:
        proto = link.split("://", 1)[0].lower()
        if proto == "vmess":
            j = json.loads(b64decode(link[8:].split("#")[0]))
            return proto, str(j["add"]).strip(), int(j["port"])
        u = urllib.parse.urlsplit(link)
        if proto == "ss" and "@" not in u.netloc:
            inner = b64decode(urllib.parse.unquote(u.netloc)).decode()
            h, p = inner.rsplit("@", 1)[1].rsplit(":", 1)
            return proto, h.strip("[]"), int(p)
        if u.hostname and u.port:
            return proto, u.hostname, u.port
    except Exception:
        pass
    return None


def parse_v2ray(text):
    for m in V2_RE.findall(text):
        hp = v2_host_port(m)
        if hp:
            yield m.split("#")[0], (m, hp)


async def test_v2ray(item):
    link, (proto, host, port) = item
    pings = []
    for _ in range(2):
        try:
            _, w, t0 = await open_conn(host, port)
            pings.append((time.perf_counter() - t0) * 1000)
            close(w)
        except Exception:
            return None
    return link, proto, sum(pings) / 2


def v2_rename(link, name):
    try:
        if link.lower().startswith("vmess://"):
            j = json.loads(b64decode(link[8:].split("#")[0]))
            j["ps"] = name
            return "vmess://" + base64.b64encode(json.dumps(j, ensure_ascii=False).encode()).decode()
        return link.split("#")[0] + "#" + urllib.parse.quote(name)
    except Exception:
        return link


# ---------------- output ----------------
def tg_proxy(s, p, sec):
    return "tg://proxy?" + urllib.parse.urlencode({"server": s, "port": p, "secret": sec})


def tg_socks(ip, p):
    return "tg://socks?" + urllib.parse.urlencode({"server": ip, "port": p})


def link_rows(rows):
    return "".join(
        f'<a class="b" href="{escape(href)}"><span>#{i} &nbsp; {escape(label)}</span><b>{ms:.0f} ms</b></a>'
        for i, (href, label, ms) in enumerate(rows, 1))


def copy_box(box_id, text):
    return (f'<button onclick="var t=document.getElementById(\'{box_id}\');t.select();'
            f'document.execCommand(\'copy\');this.textContent=\'کپی شد ✓\'">📋 کپی همه</button>'
            f'<textarea id="{box_id}" readonly>{escape(text)}</textarea>')


def write_html(sections):
    body = "".join(f"<details open><summary>{t}</summary><p>{h}</p>{c}</details>"
                   for t, h, c in sections)
    html = f"""<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Proxy Hunter</title><style>
body{{font-family:sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}}
summary{{font-size:19px;font-weight:bold;padding:10px 0;cursor:pointer}}
details{{border-bottom:1px solid #334155;padding-bottom:10px;margin-bottom:6px}}
p{{color:#94a3b8;font-size:14px;margin:4px 0 10px}}
.b{{display:flex;justify-content:space-between;gap:8px;background:#1e293b;color:#e2e8f0;text-decoration:none;
padding:13px;margin:7px 0;border-radius:12px;border:1px solid #334155;direction:ltr;font-size:14px;word-break:break-all}}
.b b{{color:#4ade80;white-space:nowrap}}
button{{width:100%;padding:14px;font-size:17px;border:0;border-radius:12px;background:#22c55e;color:#052e16;font-weight:bold}}
textarea{{width:100%;height:30vh;margin-top:10px;background:#1e293b;color:#cbd5e1;border:1px solid #334155;
border-radius:12px;direction:ltr;font-size:11px;box-sizing:border-box}}
</style></head><body><h1 style="font-size:22px">🛰️ پروکسی هانتر</h1>
<p>ساخته شده: {time.strftime('%Y-%m-%d %H:%M')}</p>{body}</body></html>"""
    with open(OUT_HTML, "w", encoding="utf-8") as f:
        f.write(html)


def to_clipboard(text):
    if not shutil.which("termux-clipboard-set"):
        return False
    try:
        subprocess.run(["termux-clipboard-set"], input=text.encode(), timeout=15, check=True)
        return True
    except Exception:
        return False


# ---------------- main ----------------
async def main():
    mode = sys.argv[1].lower() if len(sys.argv) > 1 else "all"
    sections = []
    v2_text = ""

    if mode in ("all", "tg"):
        print("\n[Telegram MTProto]")
        items = gather(MTPROTO_SOURCES, parse_mtproto)
        good = (await run_tests(items, test_mtproto, "MTProto"))[:TOP["mtproto"]]
        rows = [(tg_proxy(*it), f"{it[0]}:{it[1]}" + ("  TLS" if it[2].lower().startswith("ee") else ""), ms)
                for it, ms in good]
        sections.append(("📨 تلگرام — MTProto", "روی هر کدام بزن ← Connect. آن‌هایی که TLS دارند شانس بیشتری دارند.",
                         link_rows(rows)))

        print("\n[Telegram SOCKS5]")
        items = gather(SOCKS_SOURCES, parse_ipport)[:MAX_TEST]
        good = (await run_tests(items, test_socks, "SOCKS5"))[:TOP["socks"]]
        rows = [(tg_socks(ip, p), f"{ip}:{p}", ms) for (ip, p), ms in good]
        socks_txt = "\n".join(f"{ip}:{p}" for (ip, p), _ in good)
        sections.append(("🧦 تلگرام — SOCKS5",
                         "با SOCKS واقعی تست شده‌اند (اتصال تا سرور تلگرام). روی هر کدام بزن ← Connect. "
                         "برای فایرفاکس هم قابل استفاده‌اند.",
                         link_rows(rows) + (copy_box("socks", socks_txt) if socks_txt else "")))

    if mode in ("all", "v2ray"):
        print("\n[V2Ray configs]")
        items = gather(V2RAY_SOURCES, parse_v2ray)
        good = await run_tests(items, test_v2ray, "V2Ray")
        if len(items) > 50 and len(good) > 0.9 * len(items):
            print("     WARNING: almost all alive -> VPN is probably ON, results are fake!")
        good = good[:TOP["v2ray"]]
        v2_text = "\n".join(v2_rename(l, f"PH-{i:03d} {pr} {ms:.0f}ms")
                            for i, (l, pr, ms) in enumerate(good, 1))
        if v2_text:
            with open(OUT_V2RAY, "w", encoding="utf-8") as f:
                f.write(v2_text + "\n")
        sections.append((f"🚀 V2Ray ({len(good)}) — اینستا، تیک‌تاک، سایت‌ها، همه‌چیز",
                         "کپی کن ← v2rayNG: + ← Import config from clipboard ← ⋮ Real delay test all ← Sort by test results",
                         copy_box("v2", v2_text) if v2_text else "چیزی پیدا نشد."))

    if mode in ("all", "web"):
        print("\n[HTTP proxies]")
        items = gather(HTTP_SOURCES, parse_ipport)[:MAX_TEST]
        good = (await run_tests(items, test_http, "HTTP"))[:TOP["http"]]
        http_txt = "\n".join(f"{ip}:{p}" for (ip, p), _ in good)
        rows = "".join(f'<div class="b"><span>{ip}:{p}</span><b>{ms:.0f} ms</b></div>' for (ip, p), ms in good)
        sections.append(("🌐 HTTP — برای مرورگر",
                         "در تنظیمات پروکسی مرورگر (مثلاً فایرفاکس) یا وای‌فای گوشی وارد کن: IP و پورت.",
                         rows + (copy_box("http", http_txt) if http_txt else "")))

    write_html(sections)
    print(f"\nDone -> {OUT_HTML}")
    if v2_text and to_clipboard(v2_text):
        print("V2Ray configs copied to clipboard ✓  (v2rayNG: + -> Import config from clipboard)")
    if shutil.which("termux-open"):
        subprocess.run(["termux-open", OUT_HTML])


if __name__ == "__main__":
    asyncio.run(main())

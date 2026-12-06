#!/usr/bin/env python3
"""Merge IPTV stream URLs (from my_capture.pcapng) with EPG channel names (from epg*.pcapng).

Usage:
  ./merge_channels.py my_capture.pcapng epg.pcapng [more_epg.pcapng ...]

Outputs:
  ros_list.txt  (ChannelName,http://... format, like list.txt)
  ros_iptv.m3u  (#EXTM3U format, like iptv.m3u)
"""

import gzip
import os
import re
import shutil
import subprocess
import sys
import urllib.parse


TSHARK = os.environ.get("TSHARK") or shutil.which("tshark") or "/Applications/Wireshark.app/Contents/MacOS/tshark"


def parse_epg_names(pcap_paths):
    """Extract {mixNo: channelName} from port 33200 EPG responses across one or more pcapng files."""
    names = {}

    def scan_text(text):
        # epg7getChannelByAjax.jsp JSON: {"channelName":"CCTV-2HD",...,"mixNo":"42"}
        for m in re.finditer(
            r'"channelName"\s*:\s*"([^"]+)"[^{}]*?"mixNo"\s*:\s*"?(\d+)"?'
            r'|"mixNo"\s*:\s*"?(\d+)"?[^{}]*?"channelName"\s*:\s*"([^"]+)"',
            text,
        ):
            name = (m.group(1) or m.group(4)).strip()
            mix = int(m.group(2) or m.group(3))
            if name and mix not in names:
                names[mix] = name

        # Huawei boot-time CTCSetConfig('Channel', 'ChannelID=...,ChannelName=...,UserChannelID=...')
        for m in re.finditer(
            r'ChannelName="([^"]+)"[^;\n]*?UserChannelID="(\d+)"'
            r'|UserChannelID="(\d+)"[^;\n]*?ChannelName="([^"]+)"',
            text,
        ):
            name = (m.group(1) or m.group(4)).strip()
            mix = int(m.group(2) or m.group(3))
            if name and mix not in names:
                names[mix] = name

    def decode_best(raw):
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            try:
                return raw.decode("gb18030")
            except UnicodeDecodeError:
                return raw.decode("utf-8", "ignore")

    for pcap in pcap_paths:
        # 1. Raw TCP reassembly by relative tcp.seq (handles out-of-order fragmented TZSP packets)
        out = subprocess.check_output(
            [
                TSHARK, "-r", pcap,
                "-Y", "tcp.srcport == 33200 and tcp.len > 0",
                "-T", "fields", "-e", "tcp.stream", "-e", "tcp.seq", "-e", "tcp.payload",
            ],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        streams = {}
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) < 3 or not parts[2]:
                continue
            streams.setdefault(parts[0], {})[int(parts[1])] = bytes.fromhex(parts[2].replace(":", ""))

        for segs in streams.values():
            blob = b"".join(segs[s] for s in sorted(segs))
            scan_text(decode_best(blob))
            for m in re.finditer(b"\r\n\r\n\x1f\x8b", blob):
                try:
                    raw = gzip.decompress(blob[m.start() + 4 :])
                    scan_text(decode_best(raw))
                except Exception:
                    pass

        # 2. Dissected HTTP bodies (handles chunked + gzip automatically)
        out_http = subprocess.check_output(
            [
                TSHARK, "-r", pcap,
                "-d", "tcp.port==33200,http",
                "-Y", "tcp.srcport == 33200 and http.file_data",
                "-T", "fields", "-e", "http.file_data",
            ],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        for line in out_http.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                raw = bytes.fromhex(line.replace(":", ""))
            except ValueError:
                continue
            scan_text(decode_best(raw))

    return names


def parse_stream_capture(stream_pcap):
    """Extract ordered unique channels with (mixNo, cid, umai, url) + any /log/uni names."""
    out = subprocess.check_output(
        [
            TSHARK, "-r", stream_pcap,
            "-Y", (
                'http.request and (http.request.uri contains "01.m3u8" '
                'or http.request.uri contains "index.m3u8" '
                'or http.request.uri == "/vasroot/viscore/upc/index/main" '
                'or http.request.uri contains "/log/uni")'
            ),
            "-T", "fields", "-e", "http.host", "-e", "http.request.uri", "-e", "http.file_data",
        ],
        text=True,
        stderr=subprocess.DEVNULL,
    )

    uni_names = {}
    rows = []
    cur = None

    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        host, uri = parts[0], parts[1]
        body_hex = parts[2] if len(parts) > 2 else ""

        if "/log/uni" in uri and "_n=" in uri:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(uri).query)
            n = qs.get("_n", [""])[0].strip()
            m = qs.get("_m", [""])[0].strip()
            if n and m:
                uni_names[m] = n
        elif "index.m3u8" in uri:
            m = re.search(r"/224/(\d+)/([^/]+\.smil)", uri)
            um = re.search(r"(Umai(?:%3A|:)CHAN(?:%2F|/)\d+(?:%40|@)BESTV\.SMG\.SMG)", uri)
            if m:
                cid = m.group(1)
                umai = urllib.parse.unquote(um.group(1)) if um else ""
                if cur is None or cur["cid"] != cid:
                    if cur is not None:
                        rows.append(cur)
                    cur = {"cid": cid, "umai": umai, "mixNo": None, "url": None}
                elif umai and not cur["umai"]:
                    cur["umai"] = umai
        elif "01.m3u8" in uri:
            m = re.search(r"/224/(\d+)/", uri)
            if m and cur and cur["cid"] == m.group(1) and not cur["url"]:
                cur["url"] = f"http://{host}{uri}"
        elif uri == "/vasroot/viscore/upc/index/main" and body_hex:
            body = bytes.fromhex(body_hex.replace(":", "")).decode("utf-8", "ignore")
            u = urllib.parse.unquote(urllib.parse.parse_qs(body).get("url", [""])[0])
            m = re.search(r"mixNo=(\d+)", u)
            if m and cur and cur["mixNo"] is None:
                cur["mixNo"] = int(m.group(1))

    if cur:
        rows.append(cur)

    seen = set()
    dedup = []
    for r in rows:
        if r["url"] and r["cid"] not in seen:
            seen.add(r["cid"])
            dedup.append(r)

    return dedup, uni_names


def load_fallback_list(path):
    """Load existing list.txt {cid: name} as fallback for channels not in EPG capture."""
    old_map = {}
    if not os.path.exists(path):
        return old_map
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if "," in line:
                name, url = line.split(",", 1)
                m = re.search(r"/224/(\d+)/", url)
                if m:
                    old_map[m.group(1)] = name.strip()
    return old_map


def main():
    if len(sys.argv) < 2:
        print(__doc__.strip())
        sys.exit(1)

    stream_pcap = sys.argv[1]
    epg_pcaps = sys.argv[2:]

    channels, uni_names = parse_stream_capture(stream_pcap)
    epg_names = parse_epg_names(epg_pcaps) if epg_pcaps else {}
    fallback_path = os.path.join(os.path.dirname(os.path.abspath(stream_pcap)), "list.txt")
    old_map = load_fallback_list(fallback_path)

    out_dir = os.path.dirname(os.path.abspath(stream_pcap))
    list_out = os.path.join(out_dir, "ros_list.txt")
    m3u_out = os.path.join(out_dir, "ros_iptv.m3u")

    from_epg = 0
    from_fallback = 0
    unnamed = []

    with open(list_out, "w", encoding="utf-8") as fl, open(m3u_out, "w", encoding="utf-8") as fm:
        fm.write("#EXTM3U\n")
        for r in channels:
            mix = r["mixNo"]
            name = None
            if mix is not None and mix in epg_names:
                name = epg_names[mix]
                from_epg += 1
            elif r["umai"] in uni_names:
                name = uni_names[r["umai"]]
                from_epg += 1
            elif r["cid"] in old_map:
                name = old_map[r["cid"]]
                from_fallback += 1
            else:
                name = f"CH-{mix}" if mix is not None else f"ID-{r['cid']}"
                unnamed.append(mix)

            fl.write(f"{name},{r['url']}\n")
            fm.write(f"#EXTINF:-1 ,{name}\n{r['url']}\n")

    print(f"Total channels : {len(channels)}")
    print(f"Named from EPG : {from_epg}")
    print(f"Named fallback : {from_fallback} (from list.txt)")
    print(f"Still unnamed  : {len(unnamed)}")
    if unnamed:
        print(f"Unnamed mixNos : {unnamed[:25]}" + (" ..." if len(unnamed) > 25 else ""))
    print(f"Wrote: {list_out}")
    print(f"Wrote: {m3u_out}")


if __name__ == "__main__":
    main()

#!/usr/bin/env bash
set -euo pipefail

MODE="stream"
OUT_FILE=""

usage() {
  cat <<EOF
Usage: $(basename "$0") [--epg] [output.pcapng]

Modes:
  (default)  Capture IPTV STB outbound HTTP (port 80) to extract 01.m3u8 links.
  --epg      Capture IPTV STB bidirectional EPG traffic on port 33200 (zero video traffic)
             to capture channel names / channel list (scroll channel list or cold-reboot STB).

Environment overrides:
  ROS_HOST   SSH host alias for RouterOS (default: ros)
  IPTV_MAC   STB MAC address for DHCP IP lookup (default: 34:D8:56:30:31:BA)
  IPTV_IP    STB IP address (default: auto-detected from RouterOS DHCP)
  EPG_PORT   Single EPG port for --epg (default: 33200; set empty for all ports)
  TZSP_PORT  RouterOS TZSP streaming UDP port (default: 37008)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --epg)
      MODE="epg"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      if [[ -z "$OUT_FILE" ]]; then
        OUT_FILE="$1"
      else
        echo "Unexpected argument: $1" >&2
        usage >&2
        exit 1
      fi
      shift
      ;;
  esac
done

ROS_HOST="${ROS_HOST:-ros}"
IPTV_MAC="${IPTV_MAC:-34:D8:56:30:31:BA}"
TZSP_PORT="${TZSP_PORT:-37008}"
EPG_PORT="${EPG_PORT-33200}"

if [[ -z "$OUT_FILE" ]]; then
  if [[ "$MODE" == "epg" ]]; then
    OUT_FILE="iptv_epg_$(date +%Y%m%d_%H%M%S).pcapng"
  else
    OUT_FILE="iptv_ros_$(date +%Y%m%d_%H%M%S).pcapng"
  fi
fi

DUMPCAP="${DUMPCAP:-$(command -v dumpcap || echo /Applications/Wireshark.app/Contents/MacOS/dumpcap)}"
TSHARK="${TSHARK:-$(command -v tshark || echo /Applications/Wireshark.app/Contents/MacOS/tshark)}"

if [[ ! -x "$DUMPCAP" ]]; then
  echo "Error: dumpcap not found. Install Wireshark or set DUMPCAP=/path/to/dumpcap." >&2
  exit 1
fi

# Auto-detect RouterOS IP, local interface, and local IP
ROS_ADDR="${ROS_ADDR:-$(ssh -G "$ROS_HOST" | awk '/^hostname / {print $2; exit}')}"
if [[ -z "${LOCAL_IF:-}" ]]; then
  LOCAL_IF="$(route -n get "$ROS_ADDR" | awk '/interface:/ {print $2; exit}')"
fi
if [[ -z "${LOCAL_IP:-}" ]]; then
  LOCAL_IP="$(ipconfig getifaddr "$LOCAL_IF")"
fi

# Auto-detect IPTV STB IP by MAC from RouterOS DHCP lease (fallback to 192.168.23.124)
if [[ -z "${IPTV_IP:-}" ]]; then
  IPTV_IP="$(ssh -nT "$ROS_HOST" ":put [/ip/dhcp-server/lease/get [find mac-address=\"${IPTV_MAC}\"] active-address]" 2>/dev/null | tr -d '\r\n' || true)"
  IPTV_IP="${IPTV_IP:-192.168.23.124}"
fi

SNIFFER_STARTED=0
DUMPCAP_PID=""
STOPPED=0

stop_capture() {
  if [[ "$STOPPED" -eq 1 ]]; then
    return
  fi
  STOPPED=1

  if [[ "$SNIFFER_STARTED" -eq 1 ]]; then
    ssh -nT "$ROS_HOST" '/tool/sniffer/stop' >/dev/null 2>&1 || true
    SNIFFER_STARTED=0
  fi

  if [[ -n "$DUMPCAP_PID" ]] && kill -0 "$DUMPCAP_PID" 2>/dev/null; then
    sleep 0.5
    kill -TERM "$DUMPCAP_PID" 2>/dev/null || true
    wait "$DUMPCAP_PID" 2>/dev/null || true
  fi
}

on_interrupt() {
  echo ""
  echo "Interrupted, stopping capture..."
  stop_capture
  exit 130
}

trap stop_capture EXIT
trap on_interrupt INT TERM

echo "Mode          : ${MODE}"
echo "RouterOS host : ${ROS_HOST} (${ROS_ADDR})"
echo "IPTV STB IP   : ${IPTV_IP} (MAC ${IPTV_MAC})"
echo "Local capture : ${LOCAL_IF} (${LOCAL_IP}:${TZSP_PORT})"
echo "Output file   : ${OUT_FILE}"

# Configure RouterOS sniffer
if [[ "$MODE" == "epg" ]]; then
  echo "EPG filter    : ${EPG_PORT:-all ports} (bidirectional)"
  ssh -nT "$ROS_HOST" "/tool/sniffer/stop; /tool/sniffer/set \
    filter-interface=bridge \
    filter-ip-address=${IPTV_IP}/32 \
    filter-src-ip-address=\"\" \
    filter-dst-ip-address=\"\" \
    filter-port=\"${EPG_PORT}\" \
    filter-src-port=\"\" \
    filter-dst-port=\"\" \
    filter-operator-between-entries=and \
    streaming-enabled=yes \
    streaming-server=${LOCAL_IP}:${TZSP_PORT} \
    filter-stream=yes"
else
  ssh -nT "$ROS_HOST" "/tool/sniffer/stop; /tool/sniffer/set \
    filter-interface=bridge \
    filter-ip-address=\"\" \
    filter-src-ip-address=${IPTV_IP}/32 \
    filter-dst-ip-address=\"\" \
    filter-port=\"\" \
    filter-src-port=\"\" \
    filter-dst-port=80 \
    filter-operator-between-entries=and \
    streaming-enabled=yes \
    streaming-server=${LOCAL_IP}:${TZSP_PORT} \
    filter-stream=yes"
fi

# Include non-initial IPv4 fragments so large TZSP-wrapped HTTP responses reassemble intact
BPF_FILTER="src host ${ROS_ADDR} and dst host ${LOCAL_IP} and (udp port ${TZSP_PORT} or (ip[6:2] & 0x1fff != 0))"

# Start local TZSP capture
"$DUMPCAP" -q -i "$LOCAL_IF" -f "$BPF_FILTER" -w "$OUT_FILE" &
DUMPCAP_PID=$!
sleep 0.8

if ! kill -0 "$DUMPCAP_PID" 2>/dev/null; then
  echo "Error: dumpcap failed to start." >&2
  exit 1
fi

# Start RouterOS packet sniffer
ssh -nT "$ROS_HOST" '/tool/sniffer/start'
SNIFFER_STARTED=1

echo ""
if [[ "$MODE" == "epg" ]]; then
  echo "Now open the TV channel list on the STB and scroll/page through all channels"
  echo "(or cold-reboot the STB so it fetches the full channel table)."
fi
read -r -n 1 -s -p "Capturing... Press any key to stop and save: " || true
echo ""
echo "Stopping capture..."

stop_capture

if [[ -f "$OUT_FILE" ]]; then
  SIZE="$(ls -lh "$OUT_FILE" | awk '{print $5}')"
  echo "Saved: ${OUT_FILE} (${SIZE})"

  if [[ -x "$TSHARK" ]]; then
    if [[ "$MODE" == "epg" ]]; then
      echo ""
      python3 - "$OUT_FILE" "$TSHARK" <<'PYEOF'
import subprocess, sys, re, json, gzip

pcap, tshark = sys.argv[1], sys.argv[2]
out = subprocess.check_output([
    tshark, '-r', pcap,
    '-Y', 'tcp.srcport == 33200 and tcp.len > 0',
    '-T', 'fields', '-e', 'tcp.stream', '-e', 'tcp.seq', '-e', 'tcp.payload'
], text=True, stderr=subprocess.DEVNULL)

streams = {}
for line in out.splitlines():
    parts = line.split('\t')
    if len(parts) < 3 or not parts[2]:
        continue
    streams.setdefault(parts[0], {})[int(parts[1])] = bytes.fromhex(parts[2].replace(':', ''))

names = {}
for segs in streams.values():
    blob = b''.join(segs[s] for s in sorted(segs))
    # Also decompress any gzipped HTTP bodies inside the stream
    texts = [blob.decode('utf-8', 'ignore')]
    for m in re.finditer(b'\r\n\r\n\x1f\x8b', blob):
        try:
            texts.append(gzip.decompress(blob[m.start() + 4:]).decode('utf-8', 'ignore'))
        except Exception:
            pass
    for text in texts:
        for m in re.finditer(r'"channelName"\s*:\s*"([^"]+)"[^{}]*?"mixNo"\s*:\s*"?(\d+)"?|"mixNo"\s*:\s*"?(\d+)"?[^{}]*?"channelName"\s*:\s*"([^"]+)"', text):
            name = m.group(1) or m.group(4)
            mix = int(m.group(2) or m.group(3))
            names[mix] = name
        for m in re.finditer(r'ChannelName="([^"]+)"[^;]*?UserChannelID="(\d+)"|UserChannelID="(\d+)"[^;]*?ChannelName="([^"]+)"', text):
            name = m.group(1) or m.group(4)
            mix = int(m.group(2) or m.group(3))
            names[mix] = name

print(f"Captured EPG channel names: {len(names)}")
for mix in sorted(names)[:20]:
    print(f"  mixNo={mix:4d}  {names[mix]}")
if len(names) > 20:
    print(f"  ... ({len(names) - 20} more)")
PYEOF
    else
      echo ""
      echo "Extracted IPTV links (01.m3u8):"
      LINKS="$("$TSHARK" -r "$OUT_FILE" -Y 'http.request.uri contains "01.m3u8"' -T fields -e http.host -e http.request.uri 2>/dev/null \
        | awk 'NF>=2 && !seen[$1 $2]++ {printf("http://%s%s\n", $1, $2)}')"
      if [[ -n "$LINKS" ]]; then
        echo "$LINKS"
      else
        echo "(none found in this capture)"
      fi
    fi
  fi
fi

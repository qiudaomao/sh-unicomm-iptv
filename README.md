# sh-unicomm-iptv

Scripts and playlists for capturing **Shanghai Unicom (上海联通) IPTV** HLS (`01.m3u8`) channel URLs and EPG channel names, and generating `.m3u` playlists.

## Files

| File | Description |
| --- | --- |
| `iptv_ros.sh` | Capture IPTV traffic from MikroTik RouterOS (`ssh ros`) via `/tool/sniffer` TZSP streaming to local `dumpcap`. Supports both stream capture (default) and EPG capture (`--epg`). |
| `merge_channels.py` | Correlates `mixNo` + `01.m3u8` URLs from a stream capture with `mixNo` + `channelName` from EPG port `33200` captures to generate `ros_list.txt` and `ros_iptv.m3u`. |
| `ros_iptv.m3u` | Latest generated M3U playlist (HD & 4K channels). |
| `ros_list.txt` | Latest full `ChannelName,URL` list. |
| `capture.sh` | Legacy OpenWrt (`ssh ow`) live capture via `tcpdump` piped to Wireshark. |
| `process.sh` | Legacy `tshark` one-liner to extract `01.m3u8` URLs from `iptv_cap.pcapng`. |
| `iptv.m3u` / `list.txt` | Earlier OpenWrt capture playlists (2024). |

## Requirements

- macOS with Wireshark CLI tools (`dumpcap` and `tshark` in `PATH` or `/Applications/Wireshark.app/Contents/MacOS/`)
- `python3`
- Passwordless SSH access to your RouterOS device (`ssh ros` by default)

## Usage (RouterOS)

### 1. Capture channel stream URLs
```sh
./iptv_ros.sh my_capture.pcapng
```
- Auto-detects the IPTV STB IP from RouterOS DHCP by MAC (`IPTV_MAC`) and your local interface/IP toward `ros`.
- Captures outbound STB HTTP requests on port `80` (skipping `.ts` video download traffic to keep the `.pcapng` small).
- Flip through all channels on the STB, then **press any key** to stop the RouterOS sniffer, save the `.pcapng`, and print extracted `01.m3u8` URLs.

### 2. Capture EPG channel names
```sh
./iptv_ros.sh --epg epg_all.pcapng
```
- Captures bidirectional EPG traffic on TCP port `33200` (zero video traffic; typically < 200 KB).
- Open the TV channel list menu on the STB and scroll/page through all channels (scrolling alone triggers `epg7getChannelByAjax.jsp` with 8 channel names per page; no need to play each channel).
- Press any key to stop and save.

### 3. Merge into `ros_list.txt` and `ros_iptv.m3u`
```sh
./merge_channels.py my_capture.pcapng epg_all.pcapng
```
You can pass multiple EPG capture files (`epg.pcapng epg_all.pcapng ...`). Any channel not seen in the EPG capture falls back to `list.txt` (by `/224/<channel_id>`) or `CH-<mixNo>`.

### Environment Overrides

```sh
ROS_HOST=ros \
IPTV_MAC=34:D8:56:30:31:BA \
IPTV_IP=192.168.23.124 \
EPG_PORT=33200 \
TZSP_PORT=37008 \
./iptv_ros.sh [--epg] [output.pcapng]
```

### Technical Notes (RouterOS Sniffer)

- **TZSP wrapping:** RouterOS `/tool/sniffer` streams captured frames over UDP port `37008` (TZSP), which Wireshark/`tshark` dissect automatically.
- **IPv4 fragment reassembly:** Full-MTU HTTP responses wrapped in TZSP exceed 1500 bytes and are IPv4-fragmented; `iptv_ros.sh` includes `(ip[6:2] & 0x1fff != 0)` in the `dumpcap` BPF filter so trailing fragments are kept and HTTP bodies reassemble cleanly.
- **Single-port filter rule:** With `filter-operator-between-entries=and`, RouterOS requires a packet to match all entries in `filter-port`, so `--epg` filters a single port (`33200` by default, or empty for all ports).

## Legacy Usage (OpenWrt)

```sh
./capture.sh    # streams br-lan port 80 over SSH into Wireshark; save as iptv_cap.pcapng
./process.sh    # extracts 01.m3u8 URLs from iptv_cap.pcapng
```

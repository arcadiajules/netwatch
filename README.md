# netwatch

Lightweight packet capture and network analysis tool written in C++17. Parses Ethernet, IPv4/IPv6, TCP, UDP, ICMP, ARP, and DNS. Includes a statistics tracker, hex dump utility, pcap file I/O, and a filtering engine.

Think of it as a stripped-down Wireshark for the terminal, minus the GUI and about 2 million lines of code.

```
     .___.
     {o,o}   "i see your packets"
     |)__)
     -"-"-
```

## Features

- **Full protocol parsing** — Ethernet, IPv4, IPv6, TCP, UDP, ICMP, ARP, DNS
- **Connection tracking** — Track active connections with byte/packet counts
- **Statistics engine** — Protocol distribution, top talkers, bandwidth
- **Pcap file I/O** — Read and write standard pcap files (Wireshark compatible)
- **Hex dump** — Pretty-printed hex + ASCII dump
- **Filter engine** — Filter by protocol, port, IP, payload content, packet size
- **Demo mode** — Test the parser without root/admin privileges
- **Thread-safe** — Stats tracking and pcap writing are mutex-protected
- **No external dependencies** — Just the standard library (+ libpcap for live capture)

## Building

```bash
# Linux (needs libpcap-dev)
sudo apt install libpcap-dev
make

# Demo mode (no libpcap needed)
make demo

# Debug build with address sanitizer
make debug
```

## Usage

```bash
# Demo with constructed packets
./netwatch --demo

# Live capture
sudo ./netwatch -i eth0

# Filter TCP port 80
sudo ./netwatch -i wlan0 -f "tcp port 80"

# Capture to file
sudo ./netwatch -i eth0 -w capture.pcap -c 1000

# Read pcap file with stats
./netwatch -r capture.pcap --stats

# Hex dump mode
./netwatch -r capture.pcap -x -c 10
```

## Architecture

```
Raw bytes → EthernetParser → IP Parser → TCP/UDP/ICMP Parser → Packet struct
                                                                     ↓
                                                            [StatsTracker]
                                                            [PcapWriter]
                                                            [HexDump]
                                                            [Filter]
```

Each packet goes through layered parsing. The `Packet` struct contains all parsed fields plus computed metadata like connection keys and protocol names. The filter runs post-parse because implementing pre-parse BPF was too much work.

## Supported Protocols

| Layer | Protocols |
|-------|-----------|
| Link | Ethernet II |
| Network | IPv4, IPv6, ARP |
| Transport | TCP, UDP, ICMP |
| Application | DNS (basic query/response parsing) |
| Detection | HTTP, HTTPS, SSH, FTP, SMTP, MySQL, Redis, MongoDB (by port) |

## Known Limitations

- IPv6 extension headers are skipped (TODO)
- DNS parsing only extracts the first query name
- No TCP stream reassembly (would need a state machine and buffer management)
- Live capture requires libpcap
- Filter engine is basic compared to BPF (but way easier to use)

## License

MIT

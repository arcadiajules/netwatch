/*
 * netwatch - cli entry point
 *
 * usage:
 *   netwatch --interface eth0 --filter "tcp port 80"
 *   netwatch --read capture.pcap --stats
 *   netwatch --interface wlan0 --write output.pcap --duration 60
 *
 * or just:
 *   netwatch --demo
 * to see it parse some example packets without needing root/admin
 *
 *     .___.
 *     {o,o}   "i'm watching your packets"
 *     |)__)    - the netwatch penguin
 *     -"-"-
 */

#include "../include/netwatch.h"
#include <iostream>
#include <cstring>
#include <cstdlib>

using namespace nw;

// ---- demo mode ----
// constructs some fake packets and runs them through the parser
// so you can test without needing admin/root privileges

void run_demo() {
    std::cout << "netwatch demo mode\n";
    std::cout << "==================\n\n";

    // construct a fake TCP SYN packet (ethernet + ip + tcp)
    std::vector<uint8_t> syn_pkt(54, 0);

    // ethernet header
    auto* eth = (EthernetHeader*)syn_pkt.data();
    uint8_t dst_mac[] = {0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33};
    uint8_t src_mac[] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};
    memcpy(eth->dst_mac, dst_mac, 6);
    memcpy(eth->src_mac, src_mac, 6);
    eth->ethertype = htons(ETHER_IPV4);

    // ipv4 header
    auto* ip = (IPv4Header*)(syn_pkt.data() + 14);
    ip->ver_ihl = 0x45; // v4, 20 byte header
    ip->total_length = htons(40);
    ip->ttl = 64;
    ip->protocol = PROTO_TCP;
    // 192.168.1.100 -> 93.184.216.34 (example.com)
    ip->src_ip = (192) | (168 << 8) | (1 << 16) | (100 << 24);
    ip->dst_ip = (93) | (184 << 8) | (216 << 16) | (34 << 24);

    // tcp header
    auto* tcp = (TCPHeader*)(syn_pkt.data() + 34);
    tcp->src_port = htons(49152);
    tcp->dst_port = htons(80);
    tcp->seq_num = htonl(1000);
    tcp->data_offset = 0x50; // 20 bytes
    tcp->flags = 0x02; // SYN
    tcp->window_size = htons(65535);

    auto parsed = PacketParser::parse(syn_pkt.data(), syn_pkt.size());
    std::cout << "Packet 1: TCP SYN\n";
    std::cout << "  " << parsed.summary << "\n";
    std::cout << "  Protocol: " << parsed.protocol_name << "\n";
    std::cout << "  Src: " << parsed.src_ip << ":" << parsed.src_port << "\n";
    std::cout << "  Dst: " << parsed.dst_ip << ":" << parsed.dst_port << "\n";
    std::cout << "  Flags: " << parsed.tcp_flags << "\n";
    std::cout << "  TTL: " << (int)parsed.ttl << "\n\n";

    // construct a fake DNS query
    std::vector<uint8_t> dns_pkt(14 + 20 + 8 + 12 + 20, 0);

    eth = (EthernetHeader*)dns_pkt.data();
    memcpy(eth->dst_mac, dst_mac, 6);
    memcpy(eth->src_mac, src_mac, 6);
    eth->ethertype = htons(ETHER_IPV4);

    ip = (IPv4Header*)(dns_pkt.data() + 14);
    ip->ver_ihl = 0x45;
    ip->total_length = htons((uint16_t)(dns_pkt.size() - 14));
    ip->ttl = 128;
    ip->protocol = PROTO_UDP;
    ip->src_ip = (192) | (168 << 8) | (1 << 16) | (100 << 24);
    ip->dst_ip = (8) | (8 << 8) | (8 << 16) | (8 << 24); // 8.8.8.8

    auto* udp = (UDPHeader*)(dns_pkt.data() + 34);
    udp->src_port = htons(54321);
    udp->dst_port = htons(53);
    udp->length = htons((uint16_t)(dns_pkt.size() - 34));

    // minimal dns query for "penguin.dev"
    // yes i chose this domain on purpose
    uint8_t* dns = dns_pkt.data() + 42;
    dns[0] = 0x00; dns[1] = 0x01; // transaction id
    dns[2] = 0x01; dns[3] = 0x00; // flags (standard query)
    dns[4] = 0x00; dns[5] = 0x01; // 1 question
    // question: penguin.dev
    dns[12] = 7; // length of "penguin"
    memcpy(dns + 13, "penguin", 7);
    dns[20] = 3; // length of "dev"
    memcpy(dns + 21, "dev", 3);
    dns[24] = 0; // null terminator

    auto parsed2 = PacketParser::parse(dns_pkt.data(), dns_pkt.size());
    std::cout << "Packet 2: DNS Query\n";
    std::cout << "  " << parsed2.summary << "\n";
    std::cout << "  Protocol: " << parsed2.protocol_name << "\n";
    std::cout << "  Query: " << parsed2.dns_query << "\n\n";

    // construct a fake ARP request
    std::vector<uint8_t> arp_pkt(14 + sizeof(ARPHeader), 0);
    eth = (EthernetHeader*)arp_pkt.data();
    memcpy(eth->src_mac, src_mac, 6);
    memset(eth->dst_mac, 0xFF, 6); // broadcast
    eth->ethertype = htons(ETHER_ARP);

    auto* arp = (ARPHeader*)(arp_pkt.data() + 14);
    arp->hw_type = htons(1);
    arp->proto_type = htons(0x0800);
    arp->hw_size = 6;
    arp->proto_size = 4;
    arp->opcode = htons(1); // request
    memcpy(arp->sender_mac, src_mac, 6);
    arp->sender_ip = (192) | (168 << 8) | (1 << 16) | (100 << 24);
    arp->target_ip = (192) | (168 << 8) | (1 << 16) | (1 << 24);

    auto parsed3 = PacketParser::parse(arp_pkt.data(), arp_pkt.size());
    std::cout << "Packet 3: ARP Request\n";
    std::cout << "  " << parsed3.summary << "\n\n";

    // hex dump of the TCP packet
    std::cout << "Hex dump of TCP SYN packet:\n";
    std::cout << HexDump::format(syn_pkt) << "\n";

    // stats
    StatsTracker stats;
    stats.record(parsed);
    stats.record(parsed2);
    stats.record(parsed3);

    std::cout << "Stats after 3 packets:\n";
    std::cout << "  Total: " << stats.total_packets() << " packets, "
              << stats.total_bytes() << " bytes\n";
    std::cout << "  Protocols:\n";
    for (auto& [proto, count] : stats.protocol_counts())
        std::cout << "    " << proto << ": " << count << "\n";

    // pcap write test
    PcapWriter writer("demo_capture.pcap");
    if (writer.is_open()) {
        writer.write_packet(parsed);
        writer.write_packet(parsed2);
        writer.write_packet(parsed3);
        std::cout << "\nWrote " << writer.packets_written() << " packets to demo_capture.pcap\n";
    }

    // read it back
    PcapReader reader("demo_capture.pcap");
    if (reader.is_open()) {
        Packet read_pkt;
        int read_count = 0;
        while (reader.read_next(read_pkt)) {
            read_count++;
        }
        std::cout << "Read back " << read_count << " packets from demo_capture.pcap\n";
    }

    std::cout << "\n     .___.\n     {^,^}   demo complete!\n     |)__)\n     -\"-\"-\n\n";
}

// ---- main ----

void print_usage() {
    std::cout << "netwatch - lightweight packet capture and analysis\n\n";
    std::cout << "Usage:\n";
    std::cout << "  netwatch --demo                          Run demo with fake packets\n";
    std::cout << "  netwatch -i <iface> [options]            Live capture\n";
    std::cout << "  netwatch --read <file.pcap> [options]    Read pcap file\n";
    std::cout << "\nOptions:\n";
    std::cout << "  -i, --interface <iface>    Network interface to capture on\n";
    std::cout << "  -f, --filter <expr>        Filter expression (e.g. 'tcp port 80')\n";
    std::cout << "  -w, --write <file>         Write packets to pcap file\n";
    std::cout << "  -r, --read <file>          Read packets from pcap file\n";
    std::cout << "  -c, --count <n>            Stop after n packets\n";
    std::cout << "  -d, --duration <secs>      Stop after n seconds\n";
    std::cout << "  -x, --hex                  Show hex dump of packets\n";
    std::cout << "  -s, --stats                Show statistics summary\n";
    std::cout << "  --demo                     Run with demo packets\n";
    std::cout << "  -h, --help                 Show this help\n";
}

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 0;
    }

    std::string interface, filter_str, read_file, write_file;
    int max_count = 0, duration = 0;
    bool hex_dump = false, show_stats = false, demo = false;

    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--demo") { demo = true; }
        else if (arg == "-h" || arg == "--help") { print_usage(); return 0; }
        else if ((arg == "-i" || arg == "--interface") && i + 1 < argc) interface = argv[++i];
        else if ((arg == "-f" || arg == "--filter") && i + 1 < argc) filter_str = argv[++i];
        else if ((arg == "-w" || arg == "--write") && i + 1 < argc) write_file = argv[++i];
        else if ((arg == "-r" || arg == "--read") && i + 1 < argc) read_file = argv[++i];
        else if ((arg == "-c" || arg == "--count") && i + 1 < argc) max_count = atoi(argv[++i]);
        else if ((arg == "-d" || arg == "--duration") && i + 1 < argc) duration = atoi(argv[++i]);
        else if (arg == "-x" || arg == "--hex") hex_dump = true;
        else if (arg == "-s" || arg == "--stats") show_stats = true;
        else { std::cerr << "unknown option: " << arg << "\n"; return 1; }
    }

    if (demo) {
        run_demo();
        return 0;
    }

    // read mode
    if (!read_file.empty()) {
        PcapReader reader(read_file);
        if (!reader.is_open()) {
            std::cerr << "failed to open " << read_file << "\n";
            return 1;
        }

        CaptureFilter filter;
        if (!filter_str.empty())
            filter = CaptureFilter::parse_filter_string(filter_str);

        StatsTracker stats;
        Packet pkt;
        int count = 0;

        while (reader.read_next(pkt)) {
            if (!filter.matches(pkt)) continue;
            count++;

            std::cout << pkt.protocol_name << " " << pkt.total_len << "b | " << pkt.summary << "\n";

            if (hex_dump)
                std::cout << HexDump::format(pkt.raw) << "\n";

            stats.record(pkt);

            if (max_count > 0 && count >= max_count) break;
        }

        if (show_stats) {
            std::cout << "\n--- Statistics ---\n";
            std::cout << "Packets: " << stats.total_packets() << "\n";
            std::cout << "Bytes: " << stats.total_bytes() << "\n";
            std::cout << "Protocols:\n";
            for (auto& [proto, cnt] : stats.protocol_counts())
                std::cout << "  " << proto << ": " << cnt << "\n";
            std::cout << "Top talkers:\n";
            for (auto& [ip, cnt] : stats.top_talkers(5))
                std::cout << "  " << ip << ": " << cnt << " packets\n";
        }

        return 0;
    }

    // live capture mode
    if (!interface.empty()) {
        if (!write_file.empty())
            capture_to_file(interface, write_file, filter_str, max_count, duration);
        else
            sniff_and_print(interface, filter_str, max_count);
        return 0;
    }

    print_usage();
    return 1;
}

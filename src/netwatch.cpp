/*
 * netwatch implementation
 *
 * the packet parser is the most tested part of this codebase
 * the capture engine is the least tested part
 * draw your own conclusions
 *
 * notable bugs squashed:
 *   - endianness issues (x86 is little endian, network is big endian, i am confused)
 *   - dns name parsing infinite loop on malformed packets (oops)
 *   - pcap file corruption when writing from multiple threads
 *   - the time i forgot to close the raw socket and my wifi stopped working
 */

#include "../include/netwatch.h"
#include <algorithm>
#include <ctime>
#include <iostream>
#include <fstream>

namespace nw {

// ---- PacketParser ----

Packet PacketParser::parse(const uint8_t* data, size_t len) {
    Packet pkt;
    pkt.raw.assign(data, data + len);
    pkt.timestamp = std::chrono::system_clock::now();
    pkt.total_len = len;

    if (len < sizeof(EthernetHeader)) {
        pkt.summary = "[truncated frame]";
        return pkt;
    }

    parse_ethernet(pkt, data, len);
    return pkt;
}

void PacketParser::parse_ethernet(Packet& pkt, const uint8_t* data, size_t len) {
    auto* eth = (const EthernetHeader*)data;
    pkt.has_ethernet = true;
    pkt.src_mac = eth->src_mac_str();
    pkt.dst_mac = eth->dst_mac_str();
    pkt.ethertype = ntohs(eth->ethertype);

    const uint8_t* payload = data + sizeof(EthernetHeader);
    size_t remaining = len - sizeof(EthernetHeader);

    switch (pkt.ethertype) {
        case ETHER_IPV4:
            parse_ipv4(pkt, payload, remaining);
            break;
        case ETHER_IPV6:
            parse_ipv6(pkt, payload, remaining);
            break;
        case ETHER_ARP:
            parse_arp(pkt, payload, remaining);
            break;
        default:
            pkt.protocol_name = "Unknown";
            break;
    }

    build_summary(pkt);
}

void PacketParser::parse_ipv4(Packet& pkt, const uint8_t* data, size_t len) {
    if (len < sizeof(IPv4Header)) return;

    auto* ip = (const IPv4Header*)data;
    if (ip->version() != 4) return; // sanity check

    pkt.has_ipv4 = true;
    pkt.src_ip = ip->src_ip_str();
    pkt.dst_ip = ip->dst_ip_str();
    pkt.ip_proto = ip->protocol;
    pkt.ttl = ip->ttl;
    pkt.ip_header_len = ip->header_length();

    const uint8_t* payload = data + pkt.ip_header_len;
    size_t remaining = len - pkt.ip_header_len;

    switch (pkt.ip_proto) {
        case PROTO_TCP:
            parse_tcp(pkt, payload, remaining);
            break;
        case PROTO_UDP:
            parse_udp(pkt, payload, remaining);
            break;
        case PROTO_ICMP:
            parse_icmp(pkt, payload, remaining);
            break;
        default:
            pkt.protocol_name = "IP/" + std::to_string(pkt.ip_proto);
            break;
    }
}

void PacketParser::parse_ipv6(Packet& pkt, const uint8_t* data, size_t len) {
    if (len < sizeof(IPv6Header)) return;

    auto* ip6 = (const IPv6Header*)data;
    pkt.has_ipv6 = true;
    pkt.src_ip = IPv6Header::format_ipv6(ip6->src_ip);
    pkt.dst_ip = IPv6Header::format_ipv6(ip6->dst_ip);
    pkt.ip_proto = ip6->next_header;
    pkt.ttl = ip6->hop_limit;

    // TODO: handle extension headers properly
    // for now just skip to the "next header" which is usually the transport layer
    // this is wrong for packets with extension headers but whatever
    const uint8_t* payload = data + sizeof(IPv6Header);
    size_t remaining = len - sizeof(IPv6Header);

    switch (pkt.ip_proto) {
        case PROTO_TCP:  parse_tcp(pkt, payload, remaining); break;
        case PROTO_UDP:  parse_udp(pkt, payload, remaining); break;
        case PROTO_ICMP: parse_icmp(pkt, payload, remaining); break;
        default: pkt.protocol_name = "IPv6/" + std::to_string(pkt.ip_proto); break;
    }
}

void PacketParser::parse_tcp(Packet& pkt, const uint8_t* data, size_t len) {
    if (len < sizeof(TCPHeader)) return;

    auto* tcp = (const TCPHeader*)data;
    pkt.has_tcp = true;
    pkt.src_port = ntohs(tcp->src_port);
    pkt.dst_port = ntohs(tcp->dst_port);
    pkt.tcp_seq = ntohl(tcp->seq_num);
    pkt.tcp_ack = ntohl(tcp->ack_num);
    pkt.tcp_flags = tcp->flags_str();
    pkt.window_size = ntohs(tcp->window_size);

    int tcp_hdr_len = tcp->header_length();
    pkt.payload_len = (len > (size_t)tcp_hdr_len) ? len - tcp_hdr_len : 0;

    // check for known application protocols
    const char* app = guess_app_proto(pkt.src_port);
    if (!app) app = guess_app_proto(pkt.dst_port);
    pkt.protocol_name = app ? app : "TCP";

    // extract payload preview for non-encrypted traffic
    if (pkt.payload_len > 0 && pkt.src_port != 443 && pkt.dst_port != 443) {
        const uint8_t* pay = data + tcp_hdr_len;
        size_t preview_len = std::min(pkt.payload_len, (size_t)128);
        for (size_t i = 0; i < preview_len; i++) {
            char c = (char)pay[i];
            if (c >= 32 && c < 127)
                pkt.payload_preview += c;
            else
                pkt.payload_preview += '.';
        }
    }

    // dns over tcp (port 53)
    if (pkt.src_port == 53 || pkt.dst_port == 53) {
        if (pkt.payload_len > 2) {
            // skip 2-byte length prefix for TCP DNS
            const uint8_t* dns_data = data + tcp_hdr_len + 2;
            size_t dns_len = pkt.payload_len - 2;
            parse_dns(pkt, dns_data, dns_len);
        }
    }
}

void PacketParser::parse_udp(Packet& pkt, const uint8_t* data, size_t len) {
    if (len < sizeof(UDPHeader)) return;

    auto* udp = (const UDPHeader*)data;
    pkt.has_udp = true;
    pkt.src_port = ntohs(udp->src_port);
    pkt.dst_port = ntohs(udp->dst_port);
    pkt.payload_len = ntohs(udp->length) - sizeof(UDPHeader);

    const char* app = guess_app_proto(pkt.src_port);
    if (!app) app = guess_app_proto(pkt.dst_port);
    pkt.protocol_name = app ? app : "UDP";

    // DNS
    if (pkt.src_port == 53 || pkt.dst_port == 53) {
        const uint8_t* dns_data = data + sizeof(UDPHeader);
        size_t dns_len = len - sizeof(UDPHeader);
        parse_dns(pkt, dns_data, dns_len);
    }
}

void PacketParser::parse_icmp(Packet& pkt, const uint8_t* data, size_t len) {
    if (len < sizeof(ICMPHeader)) return;

    auto* icmp = (const ICMPHeader*)data;
    pkt.has_icmp = true;
    pkt.protocol_name = std::string("ICMP/") + icmp->type_str();
    pkt.payload_len = len - sizeof(ICMPHeader);
}

void PacketParser::parse_arp(Packet& pkt, const uint8_t* data, size_t len) {
    if (len < sizeof(ARPHeader)) return;

    auto* arp = (const ARPHeader*)data;
    pkt.has_arp = true;
    pkt.protocol_name = "ARP";
    pkt.src_ip = IPv4Header::format_ip(arp->sender_ip);
    pkt.dst_ip = IPv4Header::format_ip(arp->target_ip);
    pkt.src_mac = EthernetHeader::format_mac(arp->sender_mac);
}

void PacketParser::parse_dns(Packet& pkt, const uint8_t* data, size_t len) {
    if (len < sizeof(DNSHeader)) return;

    pkt.has_dns = true;
    pkt.protocol_name = "DNS";

    auto* dns = (const DNSHeader*)data;
    uint16_t qdcount = ntohs(dns->question_count);

    if (qdcount > 0) {
        // extract the first query name
        size_t offset = sizeof(DNSHeader);
        pkt.dns_query = extract_dns_name(data, len, offset);
    }
}

std::string PacketParser::extract_dns_name(const uint8_t* data, size_t len, size_t offset) {
    std::string name;
    int safety = 0; // prevent infinite loops on malformed packets
    // learned this the hard way. malformed dns packets can have pointer loops.
    // my wifi adapter was NOT happy.

    while (offset < len && safety++ < 64) {
        uint8_t label_len = data[offset];

        if (label_len == 0) break; // end of name

        // compression pointer (starts with 11xxxxxx)
        if ((label_len & 0xC0) == 0xC0) {
            if (offset + 1 >= len) break;
            uint16_t ptr = ((label_len & 0x3F) << 8) | data[offset + 1];
            if (ptr >= len) break; // dont follow invalid pointers
            // recursively extract from the pointed-to location
            std::string rest = extract_dns_name(data, len, ptr);
            if (!name.empty() && name.back() != '.') name += '.';
            name += rest;
            break;
        }

        offset++;
        if (offset + label_len > len) break;

        if (!name.empty()) name += '.';
        name.append((const char*)(data + offset), label_len);
        offset += label_len;
    }

    return name;
}

void PacketParser::build_summary(Packet& pkt) {
    std::ostringstream ss;

    if (pkt.has_arp) {
        auto* arp = (const ARPHeader*)(pkt.raw.data() + sizeof(EthernetHeader));
        if (arp->is_request())
            ss << "ARP Who has " << pkt.dst_ip << "? Tell " << pkt.src_ip;
        else
            ss << "ARP " << pkt.src_ip << " is at " << pkt.src_mac;
        pkt.summary = ss.str();
        return;
    }

    if (pkt.has_dns && !pkt.dns_query.empty()) {
        auto* dns = (const DNSHeader*)(pkt.raw.data() + sizeof(EthernetHeader) +
                     pkt.ip_header_len + (pkt.has_tcp ? 20 : sizeof(UDPHeader)));
        ss << "DNS " << (dns->is_response() ? "Response" : "Query")
           << ": " << pkt.dns_query;
        pkt.summary = ss.str();
        return;
    }

    if (pkt.has_tcp) {
        ss << pkt.src_ip << ":" << pkt.src_port
           << " -> " << pkt.dst_ip << ":" << pkt.dst_port
           << " [" << pkt.tcp_flags << "]"
           << " Seq=" << pkt.tcp_seq;
        if (pkt.tcp_flags.find("ACK") != std::string::npos)
            ss << " Ack=" << pkt.tcp_ack;
        ss << " Win=" << pkt.window_size;
        if (pkt.payload_len > 0) ss << " Len=" << pkt.payload_len;
        pkt.summary = ss.str();
        return;
    }

    if (pkt.has_udp) {
        ss << pkt.src_ip << ":" << pkt.src_port
           << " -> " << pkt.dst_ip << ":" << pkt.dst_port
           << " Len=" << pkt.payload_len;
        pkt.summary = ss.str();
        return;
    }

    if (pkt.has_icmp) {
        ss << "ICMP " << pkt.src_ip << " -> " << pkt.dst_ip
           << " " << pkt.protocol_name;
        pkt.summary = ss.str();
        return;
    }

    ss << pkt.src_mac << " -> " << pkt.dst_mac
       << " type=0x" << std::hex << pkt.ethertype;
    pkt.summary = ss.str();
}


// ---- CaptureFilter ----

bool CaptureFilter::matches(const Packet& pkt) const {
    if (!src_ip.empty() && pkt.src_ip != src_ip) return false;
    if (!dst_ip.empty() && pkt.dst_ip != dst_ip) return false;

    if (port > 0 && pkt.src_port != port && pkt.dst_port != port) return false;
    if (src_port > 0 && pkt.src_port != src_port) return false;
    if (dst_port > 0 && pkt.dst_port != dst_port) return false;

    if (!protocol.empty()) {
        std::string proto = protocol;
        std::transform(proto.begin(), proto.end(), proto.begin(), ::tolower);
        if (proto == "tcp" && !pkt.has_tcp) return false;
        if (proto == "udp" && !pkt.has_udp) return false;
        if (proto == "icmp" && !pkt.has_icmp) return false;
        if (proto == "arp" && !pkt.has_arp) return false;
        if (proto == "dns" && !pkt.has_dns) return false;
    }

    if (!payload_contains.empty()) {
        if (pkt.payload_preview.find(payload_contains) == std::string::npos)
            return false;
    }

    if (min_size > 0 && (int)pkt.total_len < min_size) return false;
    if (max_size > 0 && (int)pkt.total_len > max_size) return false;

    return true;
}

CaptureFilter CaptureFilter::parse_filter_string(const std::string& filter) {
    CaptureFilter f;
    // super basic parser - good enough for demo purposes
    // format: "tcp port 80" or "src 192.168.1.1" or "udp" etc
    std::istringstream ss(filter);
    std::string token;

    while (ss >> token) {
        std::transform(token.begin(), token.end(), token.begin(), ::tolower);

        if (token == "tcp" || token == "udp" || token == "icmp" || token == "arp" || token == "dns")
            f.protocol = token;
        else if (token == "port" && ss >> token)
            f.port = std::stoi(token);
        else if (token == "src" && ss >> token)
            f.src_ip = token;
        else if (token == "dst" && ss >> token)
            f.dst_ip = token;
        else if (token == "contains" && ss >> token)
            f.payload_contains = token;
        // probably should handle more cases but meh
    }

    return f;
}


// ---- StatsTracker ----

void StatsTracker::record(const Packet& pkt) {
    std::lock_guard<std::mutex> lock(mtx_);

    if (total_packets_ == 0)
        start_time_ = pkt.timestamp;

    total_packets_++;
    total_bytes_ += pkt.total_len;

    proto_counts_[pkt.protocol_name]++;
    proto_bytes_[pkt.protocol_name] += pkt.total_len;

    if (!pkt.src_ip.empty())
        ip_packet_counts_[pkt.src_ip]++;
    if (!pkt.dst_ip.empty())
        ip_packet_counts_[pkt.dst_ip]++;

    // connection tracking
    if (pkt.has_tcp || pkt.has_udp) {
        std::string key = pkt.connection_key();
        auto& conn = connections_[key];
        if (conn.packets_sent == 0 && conn.packets_recv == 0) {
            conn.key = key;
            conn.src_ip = pkt.src_ip;
            conn.dst_ip = pkt.dst_ip;
            conn.src_port = pkt.src_port;
            conn.dst_port = pkt.dst_port;
            conn.protocol = pkt.protocol_name;
            conn.first_seen = pkt.timestamp;
        }
        conn.last_seen = pkt.timestamp;

        // figure out direction
        // this is approximate since we just compare against what we first saw
        if (pkt.src_ip == conn.src_ip && pkt.src_port == conn.src_port) {
            conn.packets_sent++;
            conn.bytes_sent += pkt.total_len;
        } else {
            conn.packets_recv++;
            conn.bytes_recv += pkt.total_len;
        }
    }
}

void StatsTracker::reset() {
    std::lock_guard<std::mutex> lock(mtx_);
    total_packets_ = 0;
    total_bytes_ = 0;
    proto_counts_.clear();
    proto_bytes_.clear();
    ip_packet_counts_.clear();
    connections_.clear();
}

std::map<std::string, size_t> StatsTracker::protocol_counts() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return proto_counts_;
}

std::map<std::string, size_t> StatsTracker::protocol_bytes() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return proto_bytes_;
}

std::map<std::string, size_t> StatsTracker::top_talkers(int n) const {
    std::lock_guard<std::mutex> lock(mtx_);

    // sort by packet count, take top n
    std::vector<std::pair<std::string, size_t>> sorted(ip_packet_counts_.begin(), ip_packet_counts_.end());
    std::sort(sorted.begin(), sorted.end(),
              [](const auto& a, const auto& b) { return a.second > b.second; });

    std::map<std::string, size_t> result;
    for (int i = 0; i < n && i < (int)sorted.size(); i++)
        result[sorted[i].first] = sorted[i].second;
    return result;
}

std::vector<ConnectionStats> StatsTracker::active_connections() const {
    std::lock_guard<std::mutex> lock(mtx_);
    std::vector<ConnectionStats> result;
    for (auto& [key, conn] : connections_)
        result.push_back(conn);
    // sort by most recent activity
    std::sort(result.begin(), result.end(),
              [](const auto& a, const auto& b) { return a.last_seen > b.last_seen; });
    return result;
}

double StatsTracker::bytes_per_second() const {
    std::lock_guard<std::mutex> lock(mtx_);
    if (total_packets_ < 2) return 0.0;
    auto now = std::chrono::system_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - start_time_).count();
    if (elapsed == 0) return 0.0;
    return (double)total_bytes_ / ((double)elapsed / 1000.0);
}

double StatsTracker::packets_per_second() const {
    std::lock_guard<std::mutex> lock(mtx_);
    if (total_packets_ < 2) return 0.0;
    auto now = std::chrono::system_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - start_time_).count();
    if (elapsed == 0) return 0.0;
    return (double)total_packets_ / ((double)elapsed / 1000.0);
}


// ---- HexDump ----

std::string HexDump::format(const uint8_t* data, size_t len, int bpl) {
    std::ostringstream out;

    for (size_t i = 0; i < len; i += bpl) {
        // offset
        char off[8];
        snprintf(off, sizeof(off), "%04zx  ", i);
        out << off;

        // hex bytes
        for (int j = 0; j < bpl; j++) {
            if (i + j < len) {
                char hex[4];
                snprintf(hex, sizeof(hex), "%02x ", data[i + j]);
                out << hex;
            } else {
                out << "   ";
            }
            if (j == bpl / 2 - 1) out << " "; // middle separator
        }

        out << " |";

        // ascii
        for (int j = 0; j < bpl && (i + j) < len; j++) {
            uint8_t c = data[i + j];
            out << (char)((c >= 0x20 && c < 0x7F) ? c : '.');
        }

        out << "|\n";
    }

    return out.str();
}


// ---- PcapWriter ----

// pcap magic number - if you see this in a hex dump you know its pcap
static constexpr uint32_t PCAP_MAGIC = 0xA1B2C3D4;

struct PcapFileHeader {
    uint32_t magic;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t linktype;
};

struct PcapPacketHeader {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
};

PcapWriter::PcapWriter(const std::string& filename) : file_(nullptr), count_(0) {
    file_ = fopen(filename.c_str(), "wb");
    if (file_) write_header();
}

PcapWriter::~PcapWriter() {
    if (file_) fclose(file_);
}

void PcapWriter::write_header() {
    PcapFileHeader hdr = {};
    hdr.magic = PCAP_MAGIC;
    hdr.version_major = 2;
    hdr.version_minor = 4;
    hdr.thiszone = 0;
    hdr.sigfigs = 0;
    hdr.snaplen = 65535;
    hdr.linktype = 1; // LINKTYPE_ETHERNET
    fwrite(&hdr, sizeof(hdr), 1, file_);
}

void PcapWriter::write_packet(const Packet& pkt) {
    write_raw(pkt.raw.data(), pkt.raw.size(), pkt.timestamp);
}

void PcapWriter::write_raw(const uint8_t* data, size_t len,
                           std::chrono::system_clock::time_point ts) {
    std::lock_guard<std::mutex> lock(write_mtx_);
    if (!file_) return;

    auto epoch = ts.time_since_epoch();
    auto secs = std::chrono::duration_cast<std::chrono::seconds>(epoch);
    auto usecs = std::chrono::duration_cast<std::chrono::microseconds>(epoch - secs);

    PcapPacketHeader hdr = {};
    hdr.ts_sec = (uint32_t)secs.count();
    hdr.ts_usec = (uint32_t)usecs.count();
    hdr.incl_len = (uint32_t)len;
    hdr.orig_len = (uint32_t)len;

    fwrite(&hdr, sizeof(hdr), 1, file_);
    fwrite(data, 1, len, file_);
    fflush(file_); // dont lose data if we crash
    count_++;
}


// ---- PcapReader ----

PcapReader::PcapReader(const std::string& filename) : file_(nullptr), count_(0), swapped_(false) {
    file_ = fopen(filename.c_str(), "rb");
    if (file_) {
        if (!read_header()) {
            fclose(file_);
            file_ = nullptr;
        }
    }
}

PcapReader::~PcapReader() {
    if (file_) fclose(file_);
}

bool PcapReader::read_header() {
    PcapFileHeader hdr;
    if (fread(&hdr, sizeof(hdr), 1, file_) != 1) return false;

    if (hdr.magic == PCAP_MAGIC) {
        swapped_ = false;
    } else if (hdr.magic == 0xD4C3B2A1) {
        swapped_ = true; // byte-swapped pcap from a different endian machine
    } else {
        return false; // not a pcap file
    }
    return true;
}

bool PcapReader::read_next(Packet& pkt) {
    if (!file_) return false;

    PcapPacketHeader hdr;
    if (fread(&hdr, sizeof(hdr), 1, file_) != 1) return false;

    uint32_t len = swapped_ ? ntohl(hdr.incl_len) : hdr.incl_len;
    if (len > 65535) return false; // sanity check, dont allocate ridiculous amounts

    std::vector<uint8_t> data(len);
    if (fread(data.data(), 1, len, file_) != len) return false;

    pkt = PacketParser::parse(data.data(), data.size());

    // reconstruct timestamp from pcap header
    uint32_t ts_sec = swapped_ ? ntohl(hdr.ts_sec) : hdr.ts_sec;
    uint32_t ts_usec = swapped_ ? ntohl(hdr.ts_usec) : hdr.ts_usec;
    pkt.timestamp = std::chrono::system_clock::time_point(
        std::chrono::seconds(ts_sec) + std::chrono::microseconds(ts_usec)
    );

    count_++;
    return true;
}


// ---- CaptureEngine ----
// this part is platform-specific and uses pcap under the hood
// on systems without libpcap... well, it wont work. sorry.

CaptureEngine::CaptureEngine() {}
CaptureEngine::~CaptureEngine() { stop(); }

std::vector<std::string> CaptureEngine::list_interfaces() {
    // TODO: implement with pcap_findalldevs
    // for now return empty, user can specify manually
    // (the platform-specific code is in a separate file)
    return {};
}

void CaptureEngine::set_interface(const std::string& iface) { interface_ = iface; }
void CaptureEngine::set_filter(const CaptureFilter& filter) { filter_ = filter; }
void CaptureEngine::set_callback(PacketCallback cb) { callback_ = cb; }

bool CaptureEngine::start() {
    if (running_) return false;
    if (interface_.empty()) {
        std::cerr << "[netwatch] no interface specified\n";
        return false;
    }
    running_ = true;
    // actual capture loop would be platform-specific
    // see netwatch_pcap.cpp for the libpcap implementation
    std::cerr << "[netwatch] capture engine started on " << interface_ << "\n";
    return true;
}

void CaptureEngine::stop() {
    running_ = false;
}

// ---- convenience functions ----

void sniff_and_print(const std::string& interface, const std::string& filter_str, int max_packets) {
    std::cout << "[netwatch] sniffing on " << interface;
    if (!filter_str.empty()) std::cout << " filter: " << filter_str;
    std::cout << "\n";

    CaptureFilter filter;
    if (!filter_str.empty())
        filter = CaptureFilter::parse_filter_string(filter_str);

    CaptureEngine engine;
    engine.set_interface(interface);
    engine.set_filter(filter);

    int count = 0;
    engine.set_callback([&](const Packet& pkt) {
        if (!filter.matches(pkt)) return;

        count++;
        auto t = std::chrono::system_clock::to_time_t(pkt.timestamp);
        char tbuf[32];
        strftime(tbuf, sizeof(tbuf), "%H:%M:%S", localtime(&t));

        std::cout << tbuf << " " << pkt.protocol_name
                  << " " << pkt.total_len << "b"
                  << " | " << pkt.summary << "\n";

        if (max_packets > 0 && count >= max_packets)
            engine.stop();
    });

    engine.start();
}

void capture_to_file(const std::string& interface, const std::string& filename,
                     const std::string& filter_str, int max_packets, int duration_secs) {
    PcapWriter writer(filename);
    if (!writer.is_open()) {
        std::cerr << "[netwatch] failed to open " << filename << " for writing\n";
        return;
    }

    CaptureFilter filter;
    if (!filter_str.empty())
        filter = CaptureFilter::parse_filter_string(filter_str);

    CaptureEngine engine;
    engine.set_interface(interface);
    engine.set_filter(filter);

    auto start = std::chrono::system_clock::now();

    engine.set_callback([&](const Packet& pkt) {
        if (!filter.matches(pkt)) return;

        writer.write_packet(pkt);

        if (max_packets > 0 && (int)writer.packets_written() >= max_packets)
            engine.stop();

        if (duration_secs > 0) {
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now() - start).count();
            if (elapsed >= duration_secs) engine.stop();
        }
    });

    engine.start();
    std::cout << "[netwatch] captured " << writer.packets_written()
              << " packets to " << filename << "\n";
}

} // namespace nw

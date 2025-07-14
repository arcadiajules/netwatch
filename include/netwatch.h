/*
 * netwatch - lightweight packet capture and analysis
 *
 * basically tcpdump if tcpdump was written by someone who thinks
 * penguins are the pinnacle of evolution (they are)
 *
 * uses raw sockets on linux, npcap/winpcap on windows
 * dont run this on networks you dont own, obviously
 *
 * started: 2024
 * "finished": lol
 */

#ifndef NETWATCH_H
#define NETWATCH_H

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <deque>
#include <functional>
#include <chrono>
#include <mutex>
#include <atomic>
#include <memory>
#include <sstream>
#include <iomanip>

namespace nw {

// ---- protocol headers ----
// these match the actual wire format, hence the pragma pack
// if your compiler doesnt support this, thats a you problem

#pragma pack(push, 1)

struct EthernetHeader {
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t ethertype;

    std::string dst_mac_str() const { return format_mac(dst_mac); }
    std::string src_mac_str() const { return format_mac(src_mac); }

    static std::string format_mac(const uint8_t* mac) {
        char buf[18];
        snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        return buf;
    }
};

struct IPv4Header {
    uint8_t  ver_ihl;     // version (4 bits) + ihl (4 bits)
    uint8_t  dscp_ecn;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_fragment;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;

    int version()       const { return (ver_ihl >> 4) & 0xF; }
    int header_length() const { return (ver_ihl & 0xF) * 4; }
    int flags()         const { return (ntohs(flags_fragment) >> 13) & 0x7; }
    int fragment_off()  const { return ntohs(flags_fragment) & 0x1FFF; }

    static std::string format_ip(uint32_t ip) {
        // network byte order to dotted quad
        uint8_t* bytes = (uint8_t*)&ip;
        char buf[16];
        snprintf(buf, sizeof(buf), "%d.%d.%d.%d", bytes[0], bytes[1], bytes[2], bytes[3]);
        return buf;
    }

    std::string src_ip_str() const { return format_ip(src_ip); }
    std::string dst_ip_str() const { return format_ip(dst_ip); }
};

struct IPv6Header {
    uint32_t ver_tc_fl;       // version(4) + traffic class(8) + flow label(20)
    uint16_t payload_length;
    uint8_t  next_header;
    uint8_t  hop_limit;
    uint8_t  src_ip[16];
    uint8_t  dst_ip[16];

    int version() const { return (ntohl(ver_tc_fl) >> 28) & 0xF; }

    static std::string format_ipv6(const uint8_t* addr) {
        char buf[40];
        snprintf(buf, sizeof(buf),
            "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
            addr[0],addr[1],addr[2],addr[3],addr[4],addr[5],addr[6],addr[7],
            addr[8],addr[9],addr[10],addr[11],addr[12],addr[13],addr[14],addr[15]);
        return buf;
    }
};

struct TCPHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t  data_offset;  // upper 4 bits = offset in 32-bit words
    uint8_t  flags;
    uint16_t window_size;
    uint16_t checksum;
    uint16_t urgent_ptr;

    int header_length() const { return ((data_offset >> 4) & 0xF) * 4; }

    // flag helpers
    bool fin() const { return flags & 0x01; }
    bool syn() const { return flags & 0x02; }
    bool rst() const { return flags & 0x04; }
    bool psh() const { return flags & 0x08; }
    bool ack() const { return flags & 0x10; }
    bool urg() const { return flags & 0x20; }

    std::string flags_str() const {
        std::string s;
        if (syn()) s += "SYN ";
        if (ack()) s += "ACK ";
        if (fin()) s += "FIN ";
        if (rst()) s += "RST ";
        if (psh()) s += "PSH ";
        if (urg()) s += "URG ";
        if (!s.empty()) s.pop_back(); // trailing space
        return s;
    }
};

struct UDPHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
};

struct ICMPHeader {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint32_t rest; // varies by type

    const char* type_str() const {
        switch (type) {
            case 0:  return "Echo Reply";
            case 3:  return "Destination Unreachable";
            case 8:  return "Echo Request";
            case 11: return "Time Exceeded";
            case 30: return "Traceroute";
            default: return "Other";
        }
    }
};

// ARP because why not
struct ARPHeader {
    uint16_t hw_type;
    uint16_t proto_type;
    uint8_t  hw_size;
    uint8_t  proto_size;
    uint16_t opcode;
    uint8_t  sender_mac[6];
    uint32_t sender_ip;
    uint8_t  target_mac[6];
    uint32_t target_ip;

    bool is_request() const { return ntohs(opcode) == 1; }
    bool is_reply()   const { return ntohs(opcode) == 2; }
};

// DNS header for basic parsing
struct DNSHeader {
    uint16_t id;
    uint16_t flags;
    uint16_t question_count;
    uint16_t answer_count;
    uint16_t authority_count;
    uint16_t additional_count;

    bool is_response() const { return ntohs(flags) & 0x8000; }
};

#pragma pack(pop)

// ---- parsed packet representation ----

// ethertype constants
constexpr uint16_t ETHER_IPV4 = 0x0800;
constexpr uint16_t ETHER_IPV6 = 0x86DD;
constexpr uint16_t ETHER_ARP  = 0x0806;

// ip protocol constants
constexpr uint8_t PROTO_ICMP = 1;
constexpr uint8_t PROTO_TCP  = 6;
constexpr uint8_t PROTO_UDP  = 17;

struct Packet {
    // raw data
    std::vector<uint8_t> raw;
    std::chrono::system_clock::time_point timestamp;

    // parsed layers
    bool has_ethernet = false;
    bool has_ipv4     = false;
    bool has_ipv6     = false;
    bool has_tcp      = false;
    bool has_udp      = false;
    bool has_icmp     = false;
    bool has_arp      = false;
    bool has_dns      = false;

    // layer 2
    std::string src_mac, dst_mac;
    uint16_t ethertype = 0;

    // layer 3
    std::string src_ip, dst_ip;
    uint8_t ip_proto = 0;
    uint8_t ttl = 0;
    int ip_header_len = 0;

    // layer 4
    uint16_t src_port = 0, dst_port = 0;
    uint32_t tcp_seq = 0, tcp_ack = 0;
    std::string tcp_flags;
    uint16_t window_size = 0;

    // layer 7 (basic)
    std::string dns_query;
    std::string payload_preview; // first N bytes as string

    // computed
    size_t total_len = 0;
    size_t payload_len = 0;
    std::string protocol_name;
    std::string summary;

    // for connection tracking
    std::string connection_key() const {
        // sort ips/ports so both directions map to same key
        // this was annoying to figure out lol
        std::string a = src_ip + ":" + std::to_string(src_port);
        std::string b = dst_ip + ":" + std::to_string(dst_port);
        return (a < b) ? a + "<>" + b : b + "<>" + a;
    }
};

// ---- packet parser ----

class PacketParser {
public:
    static Packet parse(const uint8_t* data, size_t len);

private:
    static void parse_ethernet(Packet& pkt, const uint8_t* data, size_t len);
    static void parse_ipv4(Packet& pkt, const uint8_t* data, size_t len);
    static void parse_ipv6(Packet& pkt, const uint8_t* data, size_t len);
    static void parse_tcp(Packet& pkt, const uint8_t* data, size_t len);
    static void parse_udp(Packet& pkt, const uint8_t* data, size_t len);
    static void parse_icmp(Packet& pkt, const uint8_t* data, size_t len);
    static void parse_arp(Packet& pkt, const uint8_t* data, size_t len);
    static void parse_dns(Packet& pkt, const uint8_t* data, size_t len);
    static std::string extract_dns_name(const uint8_t* data, size_t len, size_t offset);
    static void build_summary(Packet& pkt);

    // guess application protocol from port number
    // this is extremely naive but works for common stuff
    static const char* guess_app_proto(uint16_t port) {
        switch (port) {
            case 80:   return "HTTP";
            case 443:  return "HTTPS";
            case 53:   return "DNS";
            case 22:   return "SSH";
            case 21:   return "FTP";
            case 25:   return "SMTP";
            case 110:  return "POP3";
            case 143:  return "IMAP";
            case 3306:  return "MySQL";
            case 5432:  return "PostgreSQL";
            case 6379:  return "Redis";
            case 8080:  return "HTTP-Alt";
            case 8443:  return "HTTPS-Alt";
            case 27017: return "MongoDB";
            default:   return nullptr;
        }
    }
};

// ---- filter engine ----
// BPF is too complex to reimplement so this is a simple string-match filter
// it handles the common cases and thats good enough for me

struct CaptureFilter {
    std::string src_ip;
    std::string dst_ip;
    uint16_t port = 0;        // match either src or dst
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    std::string protocol;     // "tcp", "udp", "icmp", "arp", "dns"
    std::string payload_contains;
    int min_size = 0;
    int max_size = 0;

    bool matches(const Packet& pkt) const;

    static CaptureFilter parse_filter_string(const std::string& filter);
};

// ---- statistics tracker ----

struct ConnectionStats {
    std::string key;
    std::string src_ip, dst_ip;
    uint16_t src_port, dst_port;
    std::string protocol;
    size_t packets_sent = 0;    // src -> dst
    size_t packets_recv = 0;    // dst -> src
    size_t bytes_sent = 0;
    size_t bytes_recv = 0;
    std::chrono::system_clock::time_point first_seen;
    std::chrono::system_clock::time_point last_seen;
};

class StatsTracker {
public:
    void record(const Packet& pkt);
    void reset();

    // getters
    size_t total_packets() const { return total_packets_; }
    size_t total_bytes() const { return total_bytes_; }

    std::map<std::string, size_t> protocol_counts() const;
    std::map<std::string, size_t> top_talkers(int n = 10) const;
    std::vector<ConnectionStats> active_connections() const;

    // bandwidth calculation
    double bytes_per_second() const;
    double packets_per_second() const;

    // per-protocol byte counts
    std::map<std::string, size_t> protocol_bytes() const;

private:
    mutable std::mutex mtx_;
    size_t total_packets_ = 0;
    size_t total_bytes_ = 0;
    std::chrono::system_clock::time_point start_time_;

    std::map<std::string, size_t> proto_counts_;
    std::map<std::string, size_t> proto_bytes_;
    std::map<std::string, size_t> ip_packet_counts_;
    std::map<std::string, ConnectionStats> connections_;
};

// ---- hex dump utility ----
// every network tool needs one of these
// i wrote this at like 4am and it works so im not touching it

class HexDump {
public:
    static std::string format(const uint8_t* data, size_t len, int bytes_per_line = 16);
    static std::string format(const std::vector<uint8_t>& data, int bytes_per_line = 16) {
        return format(data.data(), data.size(), bytes_per_line);
    }
};

// ---- pcap file writer ----
// writes pcap format so you can open captures in wireshark
// only supports the basic pcap format, not pcapng because life is short

class PcapWriter {
public:
    PcapWriter(const std::string& filename);
    ~PcapWriter();

    bool is_open() const { return file_ != nullptr; }
    void write_packet(const Packet& pkt);
    void write_raw(const uint8_t* data, size_t len,
                   std::chrono::system_clock::time_point ts);
    size_t packets_written() const { return count_; }

private:
    FILE* file_;
    size_t count_;
    std::mutex write_mtx_; // file writes are not thread safe obv

    void write_header();
};

// ---- pcap reader ----
// for reading pcap files (duh)

class PcapReader {
public:
    PcapReader(const std::string& filename);
    ~PcapReader();

    bool is_open() const { return file_ != nullptr; }
    bool read_next(Packet& pkt);
    size_t packets_read() const { return count_; }

private:
    FILE* file_;
    size_t count_;
    bool swapped_; // byte order might be different

    bool read_header();
};

// ---- capture engine ----
// this is the main interface. create one, set a filter, start capturing.
// uses callbacks because i dont want to deal with queues

class CaptureEngine {
public:
    using PacketCallback = std::function<void(const Packet&)>;

    CaptureEngine();
    ~CaptureEngine();

    // list available network interfaces
    static std::vector<std::string> list_interfaces();

    // setup
    void set_interface(const std::string& iface);
    void set_filter(const CaptureFilter& filter);
    void set_callback(PacketCallback cb);
    void set_promiscuous(bool on) { promiscuous_ = on; }
    void set_snaplen(int len) { snaplen_ = len; }

    // capture control
    bool start();
    void stop();
    bool is_running() const { return running_; }

    // stats
    const StatsTracker& stats() const { return stats_; }

private:
    std::string interface_;
    CaptureFilter filter_;
    PacketCallback callback_;
    bool promiscuous_ = false;
    int snaplen_ = 65535;

    std::atomic<bool> running_{false};
    StatsTracker stats_;

    // platform-specific handle
    void* handle_ = nullptr; // pcap_t* on most platforms

    void capture_loop();
};

// ---- convenience functions ----

// one-liner to sniff and print packets
// basically:  nw::sniff_and_print("eth0", "tcp port 80");
void sniff_and_print(const std::string& interface, const std::string& filter = "",
                     int max_packets = 0);

// capture to pcap file
void capture_to_file(const std::string& interface, const std::string& filename,
                     const std::string& filter = "", int max_packets = 0,
                     int duration_secs = 0);

} // namespace nw

// byte order helpers if not already defined
// windows doesnt have these in the standard headers because of course it doesnt
#ifdef _WIN32
#ifndef ntohs
inline uint16_t ntohs(uint16_t x) { return (x >> 8) | (x << 8); }
inline uint16_t htons(uint16_t x) { return ntohs(x); }
inline uint32_t ntohl(uint32_t x) {
    return ((x & 0xFF000000) >> 24) | ((x & 0x00FF0000) >> 8) |
           ((x & 0x0000FF00) << 8)  | ((x & 0x000000FF) << 24);
}
inline uint32_t htonl(uint32_t x) { return ntohl(x); }
#endif
#endif

#endif // NETWATCH_H

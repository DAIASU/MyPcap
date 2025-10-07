#ifndef PCAPLIB_H
#define PCAPLIB_H

#include <pcap/pcap.h>
#include <string>
#include <unordered_set>
#include <tuple>

struct FlowKey {
    uint8_t proto;
    uint32_t src_ip;
    uint16_t src_port;
    uint32_t dst_ip;
    uint16_t dst_port;

    bool operator==(const FlowKey& other) const {
        return std::tie(proto, src_ip, src_port, dst_ip, dst_port) ==
               std::tie(other.proto, other.src_ip, other.src_port, other.dst_ip, other.dst_port);
    }
};

struct FlowKeyHasher {
    std::size_t operator()(const FlowKey& key) const {
        std::size_t hash = 0;
        hash ^= std::hash<uint8_t>()(key.proto);
        hash ^= std::hash<uint32_t>()(key.src_ip);
        hash ^= std::hash<uint16_t>()(key.src_port);
        hash ^= std::hash<uint32_t>()(key.dst_ip);
        hash ^= std::hash<uint16_t>()(key.dst_port);
        return hash;
    }
};

struct PcapStats {
    struct timeval first_ts;
    struct timeval last_ts;
    uint64_t packet_count;
    uint64_t flow_count;
};

PcapStats get_pcap_stats(const std::string& filename);

void extract_by_time(const std::string& in_file, double start_sec, double end_sec, const std::string& out_file);

void extract_by_packet(const std::string& in_file, uint64_t start_idx, uint64_t end_idx, const std::string& out_file);

#endif // PCAPLIB_H
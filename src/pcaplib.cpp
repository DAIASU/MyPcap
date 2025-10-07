#include "pcaplib.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <sys/time.h>
#include <string>
#include <filesystem>

namespace {

void handle_error(const char* err) {
    fprintf(stderr, "Error: %s\n", err);
    exit(1);
}

FlowKey extract_flow_key(const u_char* pkt_data, uint32_t caplen, int datalink_type) {
    FlowKey key = {0, 0, 0, 0, 0};

    const u_char* ip_data;
    uint32_t ip_len;

    if (datalink_type == DLT_EN10MB) {
        if (caplen < 14) return key; // Too short for Ethernet
        uint16_t eth_type = ntohs(*(uint16_t*)(pkt_data + 12));
        if (eth_type != 0x0800) return key; // Not IPv4
        ip_data = pkt_data + 14; // Skip Ethernet header
        ip_len = caplen - 14;
    } else if (datalink_type == DLT_RAW) {
        ip_data = pkt_data; // No link-layer header
        ip_len = caplen;
    } else {
        return key; // Unsupported datalink type
    }

    if (ip_len < 20) return key; // Too short for IP

    uint8_t ip_ver_ihl = ip_data[0];
    if ((ip_ver_ihl >> 4) != 4) return key; // Not IPv4

    uint8_t ihl = (ip_ver_ihl & 0x0F) * 4;
    if (ip_len < ihl) return key;

    key.proto = ip_data[9];
    key.src_ip = *(uint32_t*)(ip_data + 12);
    key.dst_ip = *(uint32_t*)(ip_data + 16);

    if (key.proto == IPPROTO_TCP || key.proto == IPPROTO_UDP) {
        const u_char* trans_data = ip_data + ihl;
        uint32_t trans_len = ip_len - ihl;
        if (trans_len >= 4) {
            key.src_port = ntohs(*(uint16_t*)trans_data);
            key.dst_port = ntohs(*(uint16_t*)(trans_data + 2));
        }
    }

    return key;
}

struct StatsCallbackArgs {
    PcapStats* stats;
    std::unordered_set<FlowKey, FlowKeyHasher>* flows;
    int datalink_type;
};

void stats_callback(u_char* user, const struct pcap_pkthdr* pkthdr, const u_char* pkt_data) {
    auto* args = reinterpret_cast<StatsCallbackArgs*>(user);

    if (args->stats->packet_count == 0) {
        args->stats->first_ts = pkthdr->ts;
    }
    args->stats->last_ts = pkthdr->ts;
    args->stats->packet_count++;

    FlowKey key = extract_flow_key(pkt_data, pkthdr->caplen, args->datalink_type);
    if (key.proto != 0) {
        args->flows->insert(key);
    }
}

struct TimeExtractCallbackArgs {
    pcap_dumper_t* dumper;
    double start_sec;
    double end_sec;
};

void time_extract_callback(u_char* user, const struct pcap_pkthdr* pkthdr, const u_char* pkt_data) {
    auto* args = reinterpret_cast<TimeExtractCallbackArgs*>(user);

    double pkt_sec = pkthdr->ts.tv_sec + pkthdr->ts.tv_usec / 1000000.0;
    if (pkt_sec >= args->start_sec && pkt_sec <= args->end_sec) {
        pcap_dump((u_char*)args->dumper, pkthdr, pkt_data);
    }
}

struct PacketExtractCallbackArgs {
    pcap_dumper_t* dumper;
    uint64_t current_idx;
    uint64_t start_idx;
    uint64_t end_idx;
};

void packet_extract_callback(u_char* user, const struct pcap_pkthdr* pkthdr, const u_char* pkt_data) {
    auto* args = reinterpret_cast<PacketExtractCallbackArgs*>(user);
    args->current_idx++;

    if (args->current_idx >= args->start_idx && args->current_idx <= args->end_idx) {
        pcap_dump((u_char*)args->dumper, pkthdr, pkt_data);
    }
}

} // anonymous namespace

PcapStats get_pcap_stats(const std::string& filename) {
    std::string abs_path = std::filesystem::absolute(filename).string();
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_offline(abs_path.c_str(), errbuf);
    if (!handle) handle_error(errbuf);

    int datalink_type = pcap_datalink(handle);
    if (datalink_type != DLT_EN10MB && datalink_type != DLT_RAW) {
        char error_msg[256];
        snprintf(error_msg, sizeof(error_msg), "Unsupported datalink type %d (%s), expected Ethernet (DLT_EN10MB) or Raw IP (DLT_RAW)",
                 datalink_type, pcap_datalink_val_to_name(datalink_type) ? pcap_datalink_val_to_name(datalink_type) : "unknown");
        handle_error(error_msg);
    }

    PcapStats stats = {{0, 0}, {0, 0}, 0, 0};
    std::unordered_set<FlowKey, FlowKeyHasher> flows;

    StatsCallbackArgs user_args = {&stats, &flows, datalink_type};
    if (pcap_loop(handle, 0, stats_callback, reinterpret_cast<u_char*>(&user_args)) < 0) {
        handle_error(pcap_geterr(handle));
    }

    stats.flow_count = flows.size();
    pcap_close(handle);
    return stats;
}

void extract_by_time(const std::string& in_file, double start_sec, double end_sec, const std::string& out_file) {
    std::string abs_in_path = std::filesystem::absolute(in_file).string();
    std::string abs_out_path = std::filesystem::absolute(out_file).string();
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* in_handle = pcap_open_offline(abs_in_path.c_str(), errbuf);
    if (!in_handle) handle_error(errbuf);

    int datalink_type = pcap_datalink(in_handle);
    if (datalink_type != DLT_EN10MB && datalink_type != DLT_RAW) {
        char error_msg[256];
        snprintf(error_msg, sizeof(error_msg), "Unsupported datalink type %d (%s), expected Ethernet (DLT_EN10MB) or Raw IP (DLT_RAW)",
                 datalink_type, pcap_datalink_val_to_name(datalink_type) ? pcap_datalink_val_to_name(datalink_type) : "unknown");
        handle_error(error_msg);
    }

    pcap_dumper_t* dumper = pcap_dump_open(in_handle, abs_out_path.c_str());
    if (!dumper) handle_error(pcap_geterr(in_handle));

    TimeExtractCallbackArgs user_args = {dumper, start_sec, end_sec};
    if (pcap_loop(in_handle, 0, time_extract_callback, reinterpret_cast<u_char*>(&user_args)) < 0) {
        handle_error(pcap_geterr(in_handle));
    }

    pcap_dump_close(dumper);
    pcap_close(in_handle);
}

void extract_by_packet(const std::string& in_file, uint64_t start_idx, uint64_t end_idx, const std::string& out_file) {
    std::string abs_in_path = std::filesystem::absolute(in_file).string();
    std::string abs_out_path = std::filesystem::absolute(out_file).string();
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* in_handle = pcap_open_offline(abs_in_path.c_str(), errbuf);
    if (!in_handle) handle_error(errbuf);

    int datalink_type = pcap_datalink(in_handle);
    if (datalink_type != DLT_EN10MB && datalink_type != DLT_RAW) {
        char error_msg[256];
        snprintf(error_msg, sizeof(error_msg), "Unsupported datalink type %d (%s), expected Ethernet (DLT_EN10MB) or Raw IP (DLT_RAW)",
                 datalink_type, pcap_datalink_val_to_name(datalink_type) ? pcap_datalink_val_to_name(datalink_type) : "unknown");
        handle_error(error_msg);
    }

    pcap_dumper_t* dumper = pcap_dump_open(in_handle, abs_out_path.c_str());
    if (!dumper) handle_error(pcap_geterr(in_handle));

    PacketExtractCallbackArgs user_args = {dumper, 0, start_idx, end_idx};
    if (pcap_loop(in_handle, 0, packet_extract_callback, reinterpret_cast<u_char*>(&user_args)) < 0) {
        handle_error(pcap_geterr(in_handle));
    }

    pcap_dump_close(dumper);
    pcap_close(in_handle);
}
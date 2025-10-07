#include "pcaplib.h"
#include <cstdio>
#include <cstdlib>
#include <string>
#include <cstdint>

int main(int argc, char** argv) {
    if (argc != 5) {
        fprintf(stderr, "Usage: %s <pcap_file> <start_index> <end_index> <output_path>\n", argv[0]);
        fprintf(stderr, "Indices start from 1 (inclusive)\n");
        return 1;
    }

    std::string in_file = argv[1];
    uint64_t start_idx = strtoull(argv[2], nullptr, 10);
    uint64_t end_idx = strtoull(argv[3], nullptr, 10);
    std::string out_file = argv[4];

    if (start_idx == 0 || end_idx == 0 || start_idx > end_idx) {
        fprintf(stderr, "Invalid indices\n");
        return 1;
    }

    extract_by_packet(in_file, start_idx, end_idx, out_file);
    return 0;
}
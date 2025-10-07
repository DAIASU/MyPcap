#include "pcaplib.h"
#include <cstdio>
#include <cstdlib>
#include <string>
#include <cinttypes> // For PRIu64

int main(int argc, char** argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <pcap_file>\n", argv[0]);
        return 1;
    }

    std::string filename = argv[1];
    PcapStats stats = get_pcap_stats(filename);

    double first_sec = stats.first_ts.tv_sec + stats.first_ts.tv_usec / 1000000.0;
    double last_sec = stats.last_ts.tv_sec + stats.last_ts.tv_usec / 1000000.0;

    printf("First packet arrival time: %.6f\n", first_sec);
    printf("Last packet arrival time: %.6f\n", last_sec);
    printf("Packet number: %" PRIu64 "\n", stats.packet_count);
    printf("Flow number: %" PRIu64 "\n", stats.flow_count);

    return 0;
}
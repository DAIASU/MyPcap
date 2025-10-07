#include "pcaplib.h"
#include <cstdio>
#include <cstdlib>
#include <string>

int main(int argc, char** argv) {
    if (argc != 5) {
        fprintf(stderr, "Usage: %s <pcap_file> <start_time> <end_time> <output_path>\n", argv[0]);
        fprintf(stderr, "Times as Unix timestamps (e.g., 1728316800.123456)\n");
        return 1;
    }

    std::string in_file = argv[1];
    double start_sec = atof(argv[2]);
    double end_sec = atof(argv[3]);
    std::string out_file = argv[4];

    extract_by_time(in_file, start_sec, end_sec, out_file);
    return 0;
}
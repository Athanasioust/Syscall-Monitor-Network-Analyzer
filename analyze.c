#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <string.h>

#define ETHERNET_HEADER_SIZE 14  // Standard Ethernet header size

// Structure to store packet statistics
typedef struct {
    int total_packets;
    int total_bytes;
    int tcp_count;
    int udp_count;
} PacketStats;

// Function to process each packet
void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    PacketStats *stats = (PacketStats *)args;
    struct ip *ip_header = (struct ip *)(packet + ETHERNET_HEADER_SIZE);

    char src_ip[INET_ADDRSTRLEN], dest_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(ip_header->ip_src), src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(ip_header->ip_dst), dest_ip, INET_ADDRSTRLEN);

    char *filter_ip = (char *)stats + sizeof(PacketStats); // IP to filter

    // Check if the packet matches the given IP
    if (strcmp(src_ip, filter_ip) == 0 || strcmp(dest_ip, filter_ip) == 0) {
        stats->total_packets++;
        stats->total_bytes += header->len;

        // Determine protocol
        if (ip_header->ip_p == IPPROTO_TCP) {
            stats->tcp_count++;
        } else if (ip_header->ip_p == IPPROTO_UDP) {
            stats->udp_count++;
        }

        printf("Packet: %s -> %s | Length: %d bytes | Protocol: %s\n",
               src_ip, dest_ip, header->len,
               (ip_header->ip_p == IPPROTO_TCP) ? "TCP" : (ip_header->ip_p == IPPROTO_UDP) ? "UDP" : "Other");
    }
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        printf("Usage: %s <pcap_file> <ip_address>\n", argv[0]);
        return 1;
    }

    char *pcap_file = argv[1];
    char *filter_ip = argv[2];

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_offline(pcap_file, errbuf);
    if (!handle) {
        fprintf(stderr, "Error opening file: %s\n", errbuf);
        return 1;
    }

    printf("[INFO] Filtering traffic of %s\n", filter_ip);

    PacketStats stats = {0}; // Initialize packet statistics
    memcpy((char *)&stats + sizeof(PacketStats), filter_ip, INET_ADDRSTRLEN); // Store filter IP in struct

    pcap_loop(handle, 0, packet_handler, (u_char *)&stats);

    printf("\n[INFO] Packet Analysis Complete\n");
    printf("Total Packets: %d\n", stats.total_packets);
    printf("Total Data: %d bytes\n", stats.total_bytes);
    printf("TCP Packets: %d\n", stats.tcp_count);
    printf("UDP Packets: %d\n", stats.udp_count);

    pcap_close(handle);
    return 0;
}

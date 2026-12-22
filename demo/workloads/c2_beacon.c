/*
 * sim-c2-beacon: Safe synthetic C2 callback implant targeting ONLY local mock C2 endpoints.
 * Supports configurable base interval (5s, 15s, 30s) and jitter (0%, 10%, 25%),
 * sending consistent ~128-byte HTTP/TCP check-ins plus periodic synthetic NXDOMAIN DNS probes.
 */
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void send_beacon(const char *host, int port, int seq) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return;

    struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        close(fd);
        return;
    }

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        char req[256];
        int n = snprintf(
            req, sizeof(req),
            "POST /beacon HTTP/1.1\r\nHost: %s\r\nContent-Length: 24\r\n\r\n{\"id\":\"sim\",\"seq\":%05d}",
            host, seq
        );
        if (n > 0) {
            (void)send(fd, req, (size_t)n, 0);
            char resp[256];
            (void)recv(fd, resp, sizeof(resp), 0);
        }
    }
    close(fd);
}

static void synthetic_dga_probe(int seq) {
    // Non-existent .invalid TLD per RFC 2606 -> guaranteed NXDOMAIN, never reaches external domains
    char domain[128];
    snprintf(domain, sizeof(domain), "bcn-%06x-%04d.shade.invalid", (unsigned)(seq * 2654435761u) & 0xffffff, seq);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    if (getaddrinfo(domain, NULL, &hints, &res) == 0 && res) {
        freeaddrinfo(res);
    }
}

int main(int argc, char **argv) {
    const char *host = (argc > 1) ? argv[1] : "10.64.200.2";
    int port = (argc > 2) ? atoi(argv[2]) : 8443;
    double interval_sec = (argc > 3) ? atof(argv[3]) : 5.0;
    double jitter_pct = (argc > 4) ? atof(argv[4]) : 5.0;
    int enable_dga = (argc > 5) ? atoi(argv[5]) : 1;

    srand((unsigned)time(NULL) ^ (unsigned)getpid());
    int seq = 0;
    while (1) {
        send_beacon(host, port, seq);
        if (enable_dga && (seq % 2 == 0)) {
            synthetic_dga_probe(seq);
        }
        seq++;
        double frac = ((double)(rand() % 2001) / 1000.0) - 1.0; // [-1.0, +1.0]
        double sleep_s = interval_sec * (1.0 + frac * (jitter_pct / 100.0));
        if (sleep_s < 0.5) sleep_s = 0.5;
        usleep((useconds_t)(sleep_s * 1000000.0));
    }
    return 0;
}

/*
 * sim-miner-fallback: Safe RandomX-style memory-hard scratchpad hasher + mock Stratum client
 * used alongside real xmrig (e.g. if xmrig binary unavailable or for quick low-RAM demo profiles).
 */
#include <arpa/inet.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint64_t *g_scratch = NULL;
static size_t g_words = 0;
static int g_duty_pct = 100;

static void *hash_thread(void *arg) {
    uint64_t s = 0x9e3779b97f4a7c15ULL ^ (uint64_t)(uintptr_t)arg;
    size_t mask = g_words - 1;
    while (1) {
        // 50ms hashing burst with pseudorandom L3 cache-thrashing stride across 64MB scratchpad
        for (int i = 0; i < 400000; i++) {
            size_t idx = (size_t)(s & mask);
            uint64_t v = g_scratch[idx];
            s ^= v + 0x9e3779b97f4a7c15ULL + (s << 6) + (s >> 2);
            s *= 0xbf58476d1ce4e5b9ULL;
            s ^= s >> 31;
            g_scratch[(idx ^ (size_t)(s >> 17)) & mask] = s;
        }
        if (g_duty_pct < 100) {
            int sleep_us = (100 - g_duty_pct) * 500;
            usleep((useconds_t)sleep_us);
        }
    }
    return NULL;
}

static void *stratum_keepalive(void *arg) {
    const char *host = (const char *)arg;
    while (1) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            sleep(3);
            continue;
        }
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(3333);
        inet_pton(AF_INET, host, &addr.sin_addr);
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            const char *login = "{\"id\":1,\"jsonrpc\":\"2.0\",\"method\":\"login\",\"params\":{\"login\":\"shade\",\"pass\":\"x\"}}\n";
            (void)send(fd, login, strlen(login), 0);
            char buf[512];
            (void)recv(fd, buf, sizeof(buf), 0);
            for (int k = 2; k < 1000; k++) {
                sleep(12);
                char ka[128];
                int n = snprintf(ka, sizeof(ka), "{\"id\":%d,\"jsonrpc\":\"2.0\",\"method\":\"keepalived\",\"params\":{\"id\":\"shade-mock\"}}\n", k);
                if (send(fd, ka, (size_t)n, MSG_NOSIGNAL) <= 0) break;
                if (recv(fd, buf, sizeof(buf), 0) <= 0) break;
            }
        }
        close(fd);
        sleep(2);
    }
    return NULL;
}

int main(int argc, char **argv) {
    const char *host = (argc > 1) ? argv[1] : "10.64.200.2";
    int threads = (argc > 2) ? atoi(argv[2]) : 2;
    g_duty_pct = (argc > 3) ? atoi(argv[3]) : 100;
    if (threads < 1) threads = 1;
    if (threads > 8) threads = 8;

    // 64 MB scratchpad (power of 2 u64 words = 8M words) -> thrashes L3 cache
    g_words = 1ULL << 23;
    g_scratch = malloc(g_words * sizeof(uint64_t));
    if (!g_scratch) return 1;
    for (size_t i = 0; i < g_words; i++) {
        g_scratch[i] = i * 0x517cc1b727220a95ULL;
    }

    pthread_t net_th;
    pthread_create(&net_th, NULL, stratum_keepalive, (void *)host);

    pthread_t th[8];
    for (int i = 0; i < threads; i++) {
        pthread_create(&th[i], NULL, hash_thread, (void *)(long)(i + 1));
    }
    for (int i = 0; i < threads; i++) {
        pthread_join(th[i], NULL);
    }
    return 0;
}

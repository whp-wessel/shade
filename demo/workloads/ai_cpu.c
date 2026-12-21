/*
 * benign-ai-cpu: Multi-threaded dense quantized matrix / attention inference loop
 * mimicking llama.cpp / PyTorch CPU inference inside an AI-agent microVM sandbox.
 * Hard Negative #2: high CPU like a cryptominer, but with structured streaming memory
 * access, batch pauses, periodic weight/token disk reads, and normal API responses.
 */
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAT_N 384

static float *A;
static float *B;
static float *C;
static int g_threads = 2;

static void *gemm_worker(void *arg) {
    long tid = (long)arg;
    int rows_per = MAT_N / g_threads;
    int r0 = (int)(tid * rows_per);
    int r1 = (tid == g_threads - 1) ? MAT_N : (r0 + rows_per);

    for (int i = r0; i < r1; i++) {
        for (int k = 0; k < MAT_N; k++) {
            float aik = A[i * MAT_N + k];
            const float *bk = &B[k * MAT_N];
            float *ci = &C[i * MAT_N];
            for (int j = 0; j < MAT_N; j++) {
                ci[j] += aik * bk[j];
            }
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc > 1) {
        g_threads = atoi(argv[1]);
        if (g_threads < 1) g_threads = 1;
        if (g_threads > 8) g_threads = 8;
    }
    size_t elems = (size_t)MAT_N * MAT_N;
    A = calloc(elems, sizeof(float));
    B = calloc(elems, sizeof(float));
    C = calloc(elems, sizeof(float));
    if (!A || !B || !C) return 1;

    for (size_t i = 0; i < elems; i++) {
        A[i] = (float)((i * 1315423911u) & 255) * 0.0039f;
        B[i] = (float)((i * 2654435761u) & 255) * 0.0039f;
    }

    // Create a small synthetic model weights file for realistic periodic page-in / token output I/O
    FILE *wf = fopen("/tmp/mock_weights.bin", "wb");
    if (wf) {
        char buf[65536];
        memset(buf, 0x42, sizeof(buf));
        for (int i = 0; i < 64; i++) fwrite(buf, 1, sizeof(buf), wf); // 4 MB
        fclose(wf);
    }

    pthread_t th[8];
    int step = 0;
    while (1) {
        // Run a burst of 6 transformer-like GEMM steps (token generation burst)
        for (int s = 0; s < 6; s++) {
            memset(C, 0, elems * sizeof(float));
            for (int t = 0; t < g_threads; t++)
                pthread_create(&th[t], NULL, gemm_worker, (void *)(long)t);
            for (int t = 0; t < g_threads; t++)
                pthread_join(th[t], NULL);
        }
        // Periodic weight/context read + KV-cache checkpoint write
        FILE *rf = fopen("/tmp/mock_weights.bin", "rb");
        if (rf) {
            char rbuf[32768];
            while (fread(rbuf, 1, sizeof(rbuf), rf) > 0) {}
            fclose(rf);
        }
        FILE *of = fopen("/tmp/tokens_out.log", "ab");
        if (of) {
            fprintf(of, "batch=%d checksum=%.4f\n", step++, C[step % elems]);
            fclose(of);
        }
        // Inter-prompt idle gap (250-750ms) creating realistic bursty CPU variance
        usleep((useconds_t)(250000 + (step % 5) * 120000));
    }
    return 0;
}

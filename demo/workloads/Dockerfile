FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
    ca-certificates curl gcc g++ make libc6-dev \
    nmap zstd gzip ffmpeg python3 sqlite3 openssl netcat-openbsd dnsutils iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# Install real open-source xmrig (x86_64 static release) for authentic RandomX + Stratum harvesting;
# fallback gracefully to compiled sim_miner if network download is blocked in an offline build.
RUN set -eux; \
    XMRIG_VER="6.22.2"; \
    if curl -fsSL "https://github.com/xmrig/xmrig/releases/download/v${XMRIG_VER}/xmrig-${XMRIG_VER}-linux-static-x64.tar.gz" -o /tmp/xmrig.tgz; then \
      tar -xzf /tmp/xmrig.tgz -C /tmp && mv /tmp/xmrig-${XMRIG_VER}/xmrig /usr/local/bin/xmrig && chmod +x /usr/local/bin/xmrig && rm -rf /tmp/xmrig*; \
    else \
      echo "xmrig download skipped; will use compiled RandomX scratchpad binary"; \
    fi

WORKDIR /opt/shade-workloads
COPY demo/mock-endpoints/mock_endpoints.py /opt/shade-workloads/mock_endpoints.py
COPY demo/workloads/ai_cpu.c /opt/shade-workloads/ai_cpu.c
COPY demo/workloads/c2_beacon.c /opt/shade-workloads/c2_beacon.c
COPY demo/workloads/sim_miner.c /opt/shade-workloads/sim_miner.c
COPY demo/workloads/runner.sh /opt/shade-workloads/runner.sh

RUN gcc -O2 -pthread /opt/shade-workloads/ai_cpu.c -lm -o /usr/local/bin/shade-ai-cpu && \
    gcc -O2 /opt/shade-workloads/c2_beacon.c -o /usr/local/bin/shade-c2-beacon && \
    gcc -O2 -pthread /opt/shade-workloads/sim_miner.c -o /usr/local/bin/shade-sim-miner && \
    chmod +x /opt/shade-workloads/runner.sh /opt/shade-workloads/mock_endpoints.py

# Pre-generate a multi-file C compilation project for realistic `benign-build` hard negative
RUN mkdir -p /opt/shade-workloads/buildproj && \
    for i in $(seq 1 24); do \
      printf '#include <math.h>\n#include <stdint.h>\ndouble fn_%d(int n) { double s=0; for(int i=1;i<n;i++) s += sin(i*0.01+%d)*cos(i*0.02); return s; }\n' "$i" "$i" > "/opt/shade-workloads/buildproj/unit_${i}.c"; \
    done && \
    printf '#include <stdio.h>\ndouble fn_1(int);\nint main(void){ printf("%%f\\n", fn_1(1000)); return 0; }\n' > /opt/shade-workloads/buildproj/main.c

ENTRYPOINT ["/opt/shade-workloads/runner.sh"]

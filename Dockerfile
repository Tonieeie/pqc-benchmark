# Reproducible benchmark environment: liboqs (C) + liboqs-python + cryptography (OpenSSL).
#   docker build -t pqc-benchmark .
#   docker run --rm -v "$PWD/results:/app/results" pqc-benchmark
FROM python:3.12-slim

ARG LIBOQS_VERSION=0.16.0

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake ninja-build git ca-certificates libssl-dev \
 && rm -rf /var/lib/apt/lists/*

# Build liboqs as a shared library. OQS_DIST_BUILD keeps the optimised (AVX2 etc.)
# code paths but picks them at run time, so the image runs on any x86-64 CPU.
RUN git clone --depth 1 --branch ${LIBOQS_VERSION} https://github.com/open-quantum-safe/liboqs /tmp/liboqs \
 && cmake -S /tmp/liboqs -B /tmp/liboqs/build -G Ninja \
      -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON -DCMAKE_BUILD_TYPE=Release \
 && cmake --build /tmp/liboqs/build \
 && cmake --install /tmp/liboqs/build \
 && ldconfig \
 && rm -rf /tmp/liboqs

WORKDIR /app
COPY benchmark/requirements.txt benchmark/requirements.txt
RUN pip install --no-cache-dir -r benchmark/requirements.txt
COPY benchmark/ benchmark/

ENV BENCH_NOTE="Docker (python:3.12-slim)"
CMD ["python", "benchmark/bench.py", "--out", "results/results.json"]

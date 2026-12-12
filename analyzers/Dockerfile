# syntax=docker/dockerfile:1.7
# Static analysers for the CASTLE comparison, each at a pinned stable release.
# Build from the repository root: docker build -f analyzers/Dockerfile .

# ubuntu:26.10 for GCC 16.2. 26.04 LTS only ships a GCC 16 snapshot.
ARG BASE=docker.io/library/ubuntu@sha256:29ac5e68db830ab61b7d77c1ffdb78c73f0631de88a5d77bf4399868f64f38dd
ARG SNAPSHOT=20261212T000000Z

FROM ${BASE} AS apt-base
ARG SNAPSHOT
ENV DEBIAN_FRONTEND=noninteractive \
    SNAPSHOT=${SNAPSHOT}
# Drop unused restricted/multiverse (snapshot.ubuntu.com has served hash
# mismatches on multiverse). Try the live archive first for fast installs of
# still-current pinned versions; enable APT::Snapshot only when a pin aged out.
RUN sed -i 's/ restricted//g; s/ multiverse//g' /etc/apt/sources.list.d/ubuntu.sources \
 && echo "Acquire::Retries \"10\";" > /etc/apt/apt.conf.d/50retries \
 && apt-get update \
 && printf '%s\n' \
    '#!/bin/sh' \
    'set -eu' \
    'if apt-get install -y --no-install-recommends "$@"; then exit 0; fi' \
    'apt-get install -y --no-install-recommends ca-certificates' \
    'echo "APT::Snapshot \"$SNAPSHOT\";" > /etc/apt/apt.conf.d/50snapshot' \
    'apt-get update --error-on=any' \
    'apt-get install -y --no-install-recommends "$@"' \
    > /usr/local/bin/apt-pinned \
 && chmod +x /usr/local/bin/apt-pinned

FROM apt-base AS fetch
RUN apt-pinned \
        unzip=6.0-31ubuntu1 \
        xz-utils=5.8.3-1ubuntu1
ADD --checksum=sha256:bd4d1c434ff69ef06d19e7934c04708da677e5f2eb51f5bcf052ab91818f0094 \
    https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.6/LLVM-23.1.6-Linux-X64.tar.xz \
    /tmp/llvm.tar.xz
ADD --checksum=sha256:02be62ba931cb43e2d42bbf7abf4bd9a410cf8464cce5453934e25c90a825850 \
    https://github.com/facebook/infer/releases/download/v1.3.0/infer-linux-x86_64-v1.3.0.tar.xz \
    /tmp/infer.tar.xz
ADD --checksum=sha256:6ca6ea531ce680924145fd3058fc3a22a8485153dea0ccd7e4a213cf59da230a \
    https://github.com/esbmc/esbmc/releases/download/v8.8/esbmc-linux.zip \
    /tmp/esbmc.zip
# The full LLVM release is 2 GB; the analyser needs clang, its headers and scan-build.
RUN mkdir /opt/llvm /opt/infer \
 && tar -xJf /tmp/llvm.tar.xz -C /opt/llvm --strip-components=1 --wildcards \
        '*/bin/clang' '*/bin/clang-23' '*/bin/scan-build' '*/lib/clang/*' \
        '*/libexec/ccc-analyzer' '*/libexec/c++-analyzer' '*/share/scan-build/*' \
 && tar -xJf /tmp/infer.tar.xz -C /opt/infer --strip-components=1 \
 && unzip -q /tmp/esbmc.zip -d /tmp/esbmc \
 && mv /tmp/esbmc/release /opt/esbmc

FROM apt-base AS cppcheck
RUN apt-pinned \
        cmake=4.3.4-1ubuntu1 \
        g++=4:15.2.0-5ubuntu1 \
        make=4.4.1-3 \
        python3=3.14.7-3
ADD --checksum=sha256:d74945deb2d50393430e07596b766f8a779512c7f60dac2a30ea64e059ece57b \
    https://github.com/danmar/cppcheck/archive/refs/tags/2.22.0.tar.gz /tmp/cppcheck.tar.gz
# The match compiler is what the release binaries use; without it cppcheck is
# several times slower on the same input.
RUN mkdir /tmp/cppcheck && tar -xzf /tmp/cppcheck.tar.gz -C /tmp/cppcheck --strip-components=1 \
 && cmake -S /tmp/cppcheck -B /tmp/cppcheck/build -DCMAKE_BUILD_TYPE=Release \
        -DUSE_MATCHCOMPILER=On -DCMAKE_INSTALL_PREFIX=/opt/cppcheck -DFILESDIR=/opt/cppcheck/share \
 && cmake --build /tmp/cppcheck/build -j"$(nproc)" \
 && cmake --install /tmp/cppcheck/build

FROM apt-base
# CASTLE programs link against sqlite3, MySQL, curl and OpenSSL, so their
# headers must be present for the tools that compile the file.
RUN apt-pinned \
        gcc-16=16.2.0-3ubuntu1 \
        libc6-dev=2.44-1ubuntu2.2 \
        libcurl4-openssl-dev=8.20.0-2ubuntu11.1 \
        libmysqlclient-dev=9.7.4.1-0ubuntu0.26.10.2 \
        libsqlite3-dev=3.53.4-2 \
        libssl-dev=4.0.3-1ubuntu1 \
        make=4.4.1-3 \
        perl=5.42.3-1ubuntu0.1 \
        python3-venv=3.14.7-3 \
 && rm -rf /var/lib/apt/lists/* /usr/local/bin/apt-pinned \
 && ln -s /usr/bin/gcc-16 /usr/local/bin/gcc \
 && ln -s /usr/bin/gcc-16 /usr/local/bin/cc

COPY --from=fetch /opt/llvm /opt/llvm
COPY --from=fetch /opt/infer /opt/infer
COPY --from=fetch /opt/esbmc /opt/esbmc
COPY --from=cppcheck /opt/cppcheck /opt/cppcheck

COPY analyzers/requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/scanners \
 && /opt/scanners/bin/pip install --no-cache-dir -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt

# Runs as the caller's uid, which has no home directory in the image.
ENV PATH=/opt/scanners/bin:/opt/llvm/bin:/opt/cppcheck/bin:/opt/infer/bin:/opt/esbmc/bin:$PATH \
    HOME=/tmp

WORKDIR /src
CMD ["./analyzers/versions.sh"]

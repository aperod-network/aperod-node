FROM golang:1.25.13-bookworm AS toolchain
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
ARG UBUNTU_ARCHIVE=https://archive.ubuntu.com/ubuntu
ARG UBUNTU_SECURITY=https://security.ubuntu.com/ubuntu
# Bootstrap HTTPS with the CA bundle from the already trusted toolchain image.
# Ubuntu archive signatures remain verified with Ubuntu's own archive keyring.
COPY --from=toolchain /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN case "$UBUNTU_ARCHIVE|$UBUNTU_SECURITY" in \
    "https://archive.ubuntu.com/ubuntu|https://security.ubuntu.com/ubuntu" | \
    "https://azure.archive.ubuntu.com/ubuntu|https://azure.archive.ubuntu.com/ubuntu") ;; \
    *) echo "Unreviewed Ubuntu mirror pair" >&2; exit 1 ;; esac \
    && sed -i \
    -e "s|http://archive.ubuntu.com/ubuntu|$UBUNTU_ARCHIVE|g" \
    -e "s|http://security.ubuntu.com/ubuntu|$UBUNTU_SECURITY|g" \
    /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get -o Acquire::Retries=3 -o Acquire::https::Timeout=15 \
    -o APT::Update::Error-Mode=any update \
    && apt-get -o Acquire::Retries=3 -o Acquire::https::Timeout=15 \
    install -y --no-install-recommends \
    systemd systemd-sysv dbus git make binutils gcc libc6-dev \
    python3 python3-yaml curl jq sudo xxd ca-certificates procps util-linux \
    && rm -rf /var/lib/apt/lists/*
RUN install -d -o root -g root -m 0755 /usr/local/libexec
COPY aperod-ring-index-maintenance /usr/local/libexec/aperod-ring-index-maintenance
RUN chown root:root /usr/local/libexec/aperod-ring-index-maintenance \
    && chmod 0755 /usr/local/libexec/aperod-ring-index-maintenance
COPY --from=toolchain /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV container=docker CGO_ENABLED=0
COPY deploy /reviewed-deploy
RUN systemctl mask systemd-remount-fs.service getty.target console-getty.service
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]

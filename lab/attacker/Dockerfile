FROM debian:12.15-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssh-client \
        iputils-ping \
        netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

CMD ["sleep", "infinity"]

FROM debian:12.15-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN printf '%s\n' '#!/bin/sh' 'exit 101' > /usr/sbin/policy-rc.d \
    && chmod 0755 /usr/sbin/policy-rc.d \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        openssh-server \
        rsyslog \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /usr/sbin/policy-rc.d \
    && mkdir -p /run/sshd /var/log \
    && chmod 0755 /run/sshd \
    && sed -i '/imklog/d' /etc/rsyslog.conf \
    && if grep -Eq '^[[:space:]]*auth,authpriv\.\*' /etc/rsyslog.conf; then \
         sed -i 's|^[[:space:]]*auth,authpriv\.\*.*|auth,authpriv.* /var/log/auth.log;RSYSLOG_TraditionalFileFormat|' /etc/rsyslog.conf; \
       else \
         printf '%s\n' 'auth,authpriv.* /var/log/auth.log;RSYSLOG_TraditionalFileFormat' >> /etc/rsyslog.conf; \
       fi \
    && printf '%s\n' \
        'PasswordAuthentication yes' \
        'KbdInteractiveAuthentication no' \
        'PermitRootLogin no' \
        'UsePAM yes' \
        'SyslogFacility AUTH' \
        > /etc/ssh/sshd_config.d/00-lab.conf \
    && printf '%s\n' 'LANG=C.UTF-8' > /etc/default/locale \
    && sshd -t \
    && rm -f /etc/ssh/ssh_host_*

COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]

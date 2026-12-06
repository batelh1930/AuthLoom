#!/bin/sh
set -eu

if [ -z "${LAB_USER:-}" ] || [ -z "${LAB_PASSWORD:-}" ]; then
  echo "LAB_USER and LAB_PASSWORD are required" >&2
  exit 1
fi

if [ "$LAB_USER" = "root" ]; then
  echo "LAB_USER must not be root" >&2
  exit 1
fi

printf '%s' "$LAB_USER" | grep -Eq '^[a-z_][a-z0-9_-]{0,31}$' || {
  echo "LAB_USER must be a short lowercase name" >&2
  exit 1
}

if ! id "$LAB_USER" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash "$LAB_USER"
fi

printf '%s:%s\n' "$LAB_USER" "$LAB_PASSWORD" | chpasswd

ssh-keygen -A

mkdir -p /run/sshd /var/log
chmod 0755 /run/sshd

if [ -f /run/rsyslogd.pid ]; then
  rm -f /run/rsyslogd.pid
fi

rsyslogd

i=0
while [ "$i" -lt 50 ]; do
  if [ -S /dev/log ]; then
    break
  fi
  if [ -S /run/systemd/journal/dev-log ]; then
    ln -sfn /run/systemd/journal/dev-log /dev/log
    break
  fi
  i=$((i + 1))
  sleep 0.1
done

if [ ! -S /dev/log ]; then
  echo "syslog socket /dev/log was not created" >&2
  exit 1
fi

exec /usr/sbin/sshd -D

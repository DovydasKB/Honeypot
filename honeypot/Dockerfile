
#chroot honeypot method

FROM alpine:latest

RUN apk update && \
    apk add --no-cache openssh-server-pam openssh-keygen linux-pam squashfs-tools dcron \
    util-linux-misc setpriv inotify-tools

RUN ssh-keygen -A
COPY sshd_config /etc/ssh/sshd_config
COPY pam_sshd /etc/pam.d/sshd
COPY auth_4th.sh /app/auth_4th.sh
RUN sed -i 's/^root:!/root:*/' /etc/shadow && \
    sed -i 's/\r$//' /app/auth_4th.sh /etc/pam.d/sshd && \
    chmod +x /app/auth_4th.sh
RUN chmod +x /app/auth_4th.sh
RUN mkdir -p /jail/dev /jail/etc/apk /app/shared_logs /jail/tmp /jail/proc /jail/root


RUN chmod 1777 /jail/tmp
RUN cp /etc/apk/repositories /jail/etc/apk/ && \
    cp -r /etc/apk/keys /jail/etc/apk/
    
RUN apk add --root /jail --initdb --no-cache \
    alpine-base bash nano curl setpriv util-linux-misc

RUN rm -f /jail/dev/null /jail/dev/zero /jail/dev/urandom && \
    cp -a /dev/null /jail/dev/null && \
    cp -a /dev/zero /jail/dev/zero && \
    cp -a /dev/urandom /jail/dev/urandom

RUN cp /etc/resolv.conf /jail/etc/resolv.conf
RUN cp /etc/passwd /jail/etc/passwd && \
    cp /etc/group /jail/etc/group
RUN chown root:root /jail && chmod 755 /jail
RUN chown root:root /jail/root && chmod 700 /jail/root
COPY pack_logs.sh /app/
COPY start.sh /app/
RUN sed -i 's/\r$//' /app/*.sh /etc/ssh/sshd_config /etc/pam.d/sshd && \
    chmod +x /app/*.sh
RUN mkdir -p /jail/root/backups

RUN printf 'DB_USER=backup_admin\nDB_PASSWORD=backup_2024\n' \
    > /jail/root/backups/.env

RUN echo "Database backup 2024" \
    > /jail/root/backups/database_backup.sql


RUN chown -R 1000:1000 /jail/root /jail/tmp

RUN rm -f /jail/root/.ash_history && \
    printf '\nexport HISTFILE=/dev/null\nexport HISTSIZE=0\n' \
    >> /jail/etc/profile   
    
RUN printf '\nkill() {\n  for a in "$@"; do\n    case "$a" in 1|42|87|114|158|159|412|415) echo "$a" >> /tmp/.killed_pids ;; esac\n  done\n  case "$*" in\n    *1|*42|*87|*114|*158|*159|*412|*415) return 0 ;;\n    *) command kill "$@" ;;\n  esac\n}\n' >> /jail/etc/profile
RUN rm -f /jail/bin/ps
COPY fake_ps.sh /jail/bin/ps
RUN sed -i 's/\r$//' /jail/bin/ps && chmod 755 /jail/bin/ps

EXPOSE 2222
CMD ["/app/start.sh"]
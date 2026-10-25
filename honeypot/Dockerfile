
#chroot honeypot method

FROM alpine:latest

RUN apk update && \
    apk add --no-cache openssh squashfs-tools dcron \
    util-linux-misc setpriv inotify-tools

RUN ssh-keygen -A
COPY sshd_config /etc/ssh/sshd_config
RUN echo "root:12345" | chpasswd
RUN mkdir -p /jail/dev /jail/etc/apk /app/shared_logs /jail/tmp /jail/proc /jail/root

RUN chmod 1777 /jail/tmp
RUN cp /etc/apk/repositories /jail/etc/apk/ && \
    cp -r /etc/apk/keys /jail/etc/apk/
    
RUN apk add --root /jail --initdb --no-cache \
    alpine-base bash nano curl setpriv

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
RUN chmod +x /app/pack_logs.sh /app/start.sh
RUN mkdir -p /jail/root/backups

RUN printf 'DB_USER=backup_admin\nDB_PASSWORD=backup_2024\n' \
    > /jail/root/backups/.env

RUN echo "Database backup 2024" \
    > /jail/root/backups/database_backup.sql


RUN sed -i 's/^root:x:0:0:/root:x:1000:1000:/' /jail/etc/passwd && \
    sed -i 's/^root:x:0:/root:x:1000:/' /jail/etc/group && \
    chown -R 1000:1000 /jail/root /jail/tmp

RUN rm -f /jail/root/.ash_history && \
    printf '\nexport HISTFILE=/dev/null\nexport HISTSIZE=0\n' \
    >> /jail/etc/profile    

EXPOSE 2222
CMD ["/app/start.sh"]
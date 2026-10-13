
#chroot honeypot method

FROM alpine:latest

RUN apk update && \
    apk add --no-cache openssh squashfs-tools dcron

RUN ssh-keygen -A
COPY sshd_config /etc/ssh/sshd_config
RUN echo "root:12345" | chpasswd
RUN mkdir -p /jail/dev /jail/etc/apk /app/shared_logs /jail/tmp /jail/proc /jail/root

RUN chmod 1777 /jail/tmp
RUN cp /etc/apk/repositories /jail/etc/apk/ && \
    cp -r /etc/apk/keys /jail/etc/apk/
RUN apk add --root /jail --initdb --no-cache alpine-base bash nano curl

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
RUN echo "* * * * * /app/pack_logs.sh" > /etc/crontabs/root

EXPOSE 2222
CMD ["/app/start.sh"]
FROM alpine:3.23
RUN apk add --no-cache socat
EXPOSE 2222
ENTRYPOINT ["socat"]
CMD ["-d", "-d", "-d", \
    "TCP-LISTEN:2222,fork,reuseaddr", \
    "TCP:honeypot_app:2222"]
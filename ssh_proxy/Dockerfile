FROM alpine:3.23
RUN apk add --no-cache socat
RUN mkdir -p /app/proxy_logs
COPY forward.sh /app/forward.sh
RUN sed -i 's/\r$//' /app/forward.sh && chmod +x /app/forward.sh
EXPOSE 2222
ENTRYPOINT ["socat"]
CMD ["TCP-LISTEN:2222,fork,reuseaddr", "EXEC:/app/forward.sh"]
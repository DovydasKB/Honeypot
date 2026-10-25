FROM python:3.9-slim
WORKDIR /app
RUN mkdir -p /app/shared_logs /app/db
CMD while true; do \
      for s in /app/shared_logs/sessions/*; do \
        [ -f "$s/.done" ] || continue; \
        id="${s##*/}"; \
        dest="/app/db/sessions/$id"; \
        [ -f "$dest/.complete" ] && continue; \
        mkdir -p "$dest"; \
        cp -a "$s/." "$dest/" || continue; \
        touch "$dest/.complete"; \
      done; \
      sleep 2; \
    done
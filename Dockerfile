FROM python:3.12-slim
WORKDIR /app
COPY probe.py ./
RUN useradd --uid 10001 --no-create-home probe
USER probe
# targets.json is expected to be bind-mounted to /app/targets.json
# (see docker-compose.yml) or provided via PROBE_TARGETS_FILE.
CMD ["python", "-u", "probe.py"]

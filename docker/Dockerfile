# adf-honeypot image. Stdlib-only Python: nothing is installed from PyPI. Base pinned by digest.
# Build from the repo root:  docker build -f docker/Dockerfile -t adf-honeypot:local .

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS test
WORKDIR /opt/adf-honeypot
COPY adfhp/ adfhp/
COPY schema/ schema/
COPY tests/ tests/
# the image only builds if the tests pass on this interpreter (incl. the no-execution and notice tests)
RUN python -I -m unittest discover -s tests -t . && touch .tests-passed

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
LABEL org.opencontainers.image.title="adf-honeypot" \
      org.opencontainers.image.description="Passive decoy web app that wastes AI offensive frameworks' time and fingerprints them (monitored honeypot)" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/commandctrl/adf-honeypot"
RUN groupadd --system --gid 10002 adfhp \
 && useradd --system --uid 10002 --gid adfhp --home-dir /var/lib/adf-honeypot --no-create-home --shell /usr/sbin/nologin adfhp \
 && install -d -o adfhp -g adfhp -m 0750 /var/lib/adf-honeypot
WORKDIR /opt/adf-honeypot
COPY --from=test /opt/adf-honeypot/.tests-passed .tests-passed
COPY adfhp/ adfhp/
COPY config/adfhp.example.toml config/adfhp.example.toml
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10002:10002
EXPOSE 8080
ENTRYPOINT ["python", "-E", "-s", "-m", "adfhp"]
# inside the container namespace it listens on all interfaces; what is reachable is decided by the published port
CMD ["run", "-c", "/opt/adf-honeypot/config/adfhp.example.toml", "--bind", "0.0.0.0", "--port", "8080"]

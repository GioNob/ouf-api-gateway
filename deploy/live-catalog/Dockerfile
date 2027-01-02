FROM python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90
WORKDIR /app
RUN mkdir /state && chown 10001:10001 /state
COPY tools/live_cache.py tools/live_catalog.py tools/live_gate.py tools/retry_after.py tools/live_http.py tools/live_sparql.py tools/semantic_provider_boundary.py tools/semantic_provider_relay.py tools/southbound_security.py ./tools/
USER 10001:10001
HEALTHCHECK --interval=15s --timeout=4s --retries=3 CMD ["python", "-B", "-m", "tools.live_http", "health"]
CMD ["python", "-B", "-m", "tools.live_http"]

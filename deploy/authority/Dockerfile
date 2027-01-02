FROM python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90
ARG REVISION
LABEL org.opencontainers.image.revision=$REVISION \
      org.opencontainers.image.source="https://github.com/GioNob/ouf-api-gateway"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY deploy/authority/requirements-authority.txt .
RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements-authority.txt
COPY tools/analysis_batch_*.py tools/owner_timeouts.py tools/retry_after.py tools/authority_credentials.py tools/mcp_dispatch_contract.py \
     tools/csv_chat.py tools/shared_contracts.py \
     tools/large_files.py tools/release_family_semantic_mcp.py tools/delegation_functions.py tools/
COPY config/shared-contracts.json config/
COPY schemas/mcp-gateway-semantic-proposals-v1.json schemas/
COPY contracts/ouf.exchange-extensions.v1/deadlines.json contracts/ouf.exchange-extensions.v1/
COPY contracts/semantic-search-batch-v1.json contracts/semantic-search-batch-v2.json contracts/
COPY schemas/mcp-gateway-semantic-discovery-request-dispatch-v1.json \
     schemas/mcp-gateway-semantic-discovery-status-dispatch-v1.json \
     schemas/mcp-gateway-semantic-discovery-candidates-dispatch-v1.json \
     schemas/semantic-table-request-v1.json \
     schemas/semantic-table-assess-v1.json \
     schemas/semantic-table-assess-v2.json \
     schemas/semantic-table-row-classes-v1.json \
     schemas/analysis-batch-file-unit-plan-v1.json schemas/
COPY deploy/authority/entrypoint.py .
USER 65532:65532
VOLUME ["/tmp"]
ENTRYPOINT ["python", "/app/entrypoint.py"]

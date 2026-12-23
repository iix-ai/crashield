FROM python:3.11-slim
WORKDIR /app
COPY crashield_core.py mcp_server.py pyproject.toml README.md ./
RUN pip install --no-cache-dir .
ENTRYPOINT ["crashield-mcp"]

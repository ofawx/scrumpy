FROM ghcr.io/astral-sh/uv:0.11 AS uv

FROM python:3.12-slim-bookworm AS build

COPY --from=uv /uv /bin/
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never

WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-cache --extra nac --no-install-project
COPY README.md LICENSE ./
COPY src ./src
RUN uv sync --locked --no-cache --extra nac --no-editable


FROM python:3.12-slim-bookworm

ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 SCRUMPY_DATA_DIR=/data SCRUMPY_NAC_DIR=/data/nac

RUN useradd --uid 1000 scrumpy \
    && install -d -o scrumpy -g scrumpy /data
COPY --from=build /app/.venv /app/.venv

USER scrumpy
VOLUME /data
EXPOSE 49558
HEALTHCHECK CMD ["python", "-c", "import os; from urllib.request import urlopen; from scrumpy.config import load_config; c = load_config(os.environ.get('SCRUMPY_CONFIG')); urlopen(f'http://{c.listen_host}:{c.listen_port}/', timeout=3)"]
ENTRYPOINT ["scrumpy"]

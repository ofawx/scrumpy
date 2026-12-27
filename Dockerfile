FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 SCRUMPY_DATA_DIR=/data SCRUMPY_NAC_DIR=/data/nac

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir '.[nac]' \
    && useradd --uid 1000 scrumpy \
    && install -d -o scrumpy -g scrumpy /data

USER scrumpy
VOLUME /data
EXPOSE 49558
HEALTHCHECK CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:49558/', timeout=3)"]
ENTRYPOINT ["scrumpy"]

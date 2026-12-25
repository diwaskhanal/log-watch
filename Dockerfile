FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --disable-pip-version-check . \
    && useradd --system --uid 10001 --no-create-home logwatch

# Reading logs needs no special rights inside the container.
USER logwatch
WORKDIR /logs
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["log-watch"]
CMD ["--help"]

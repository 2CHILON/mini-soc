FROM python:3.13-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py demo-locations.toml ./
# The location database is saved here, in a Docker volume.
RUN mkdir /data && chown 10001 /data

# Used only by "docker compose run --rm enricher-tests".
FROM base AS test
COPY requirements-test.txt .
RUN pip install --no-cache-dir -r requirements-test.txt
COPY tests tests
USER 10001
CMD ["python", "-m", "pytest", "-v", "-p", "no:cacheprovider"]

FROM base AS enricher
# Run without root rights.
USER 10001
CMD ["python", "main.py"]

FROM python:3.13-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
COPY rules rules

# Used only by "docker compose run --rm detector-tests".
FROM base AS test
COPY requirements-test.txt .
RUN pip install --no-cache-dir -r requirements-test.txt
COPY tests tests
USER 10001
CMD ["python", "-m", "pytest", "-v", "-p", "no:cacheprovider"]

FROM base AS detector
# Run without root rights.
USER 10001
CMD ["python", "main.py"]

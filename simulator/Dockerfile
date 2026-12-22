FROM python:3.13-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY *.py ./

# Used only by "docker compose run --rm simulator-tests".
FROM base AS test
COPY requirements-test.txt .
RUN pip install --no-cache-dir -r requirements-test.txt
COPY tests tests
USER 10001
CMD ["python", "-m", "pytest", "-v", "-p", "no:cacheprovider"]

# ENTRYPOINT lets options follow the name: docker compose run --rm simulator --fast
FROM base AS simulator
ENTRYPOINT ["python", "main.py"]

# Used only by "docker compose run --rm aws-tests". The server itself does not use it.
FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements-test.txt .
RUN pip install --no-cache-dir -r requirements-test.txt
COPY template.yml start.sh ./
COPY tests tests
USER 10001
CMD ["python", "-m", "pytest", "-v", "-p", "no:cacheprovider"]

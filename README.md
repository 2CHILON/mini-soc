# MiniSOC

A small security monitoring system (SIEM). It will collect logs, look for attacks and show alerts on a dashboard.

**Status:** in development. Only Redis and OpenSearch are set up so far.

## How it fits together

```text
log files -> agent -> Redis -> parser -> OpenSearch -> API -> dashboard
                                             ^
                                             |
                                      detection rules
```

| Part | Job | Status |
|---|---|---|
| Redis | Holds raw logs until they are processed | Set up |
| OpenSearch | Stores and searches events and alerts | Set up |
| Everything else | Collects, parses, detects and displays | Planned |

## Run it

You need Docker Desktop running, with about 4 GB of free memory.

1. Copy the settings file: `cp .env.example .env`
2. Open `.env` and set both passwords.
3. Start the services: `docker compose up -d --wait`
4. Stop them and free the memory: `docker compose down`

Your data is kept when you stop. `docker compose down -v` deletes it.

## Security

Redis and OpenSearch need a password and accept connections only from your own computer. OpenSearch uses a self-signed demo certificate, which is for local use only.

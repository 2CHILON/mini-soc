#!/bin/bash
# Starts MiniSOC on the AWS server. minisoc.service runs this at every start.
set -euo pipefail

SETTING=/minisoc/env
REGION=us-east-1
MINUTES=180

read_settings() {
    aws ssm get-parameter --name "$SETTING" --with-decryption --region "$REGION" \
        --query Parameter.Value --output text
}

# Inside a function, so Bash has read all of it before "git pull" changes this file.
main() {
    # First, so that a mistake below can never leave the server running and costing money.
    shutdown -h "+$MINUTES"

    cd "$(dirname "$0")/.."
    git pull --ff-only || echo "Could not get the newest code. Using the code already here."

    # Only root may read the file with the passwords.
    umask 077
    local settings=""
    for _ in 1 2 3 4 5; do
        settings=$(read_settings) && break
        sleep "${RETRY_SECONDS:-10}"
    done
    if [ -z "$settings" ]; then
        echo "Could not read $SETTING from Parameter Store. Is it there, in $REGION?" >&2
        exit 1
    fi
    # Text pasted on Windows can have extra line endings, which would spoil the passwords.
    {
        printf '%s\n' "$settings" | tr -d '\r'
        echo "COMPOSE_FILE=docker-compose.yml:docker-compose.aws.yml"
    } > .env

    docker compose up -d --build --wait
    # Old versions would slowly fill the disk.
    docker image prune -f
}

main
exit

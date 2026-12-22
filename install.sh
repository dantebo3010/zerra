#!/usr/bin/env bash
# Installs Zerra to ~/.zerra (or $ZERRA_DIR) and starts it with Docker Compose.
set -euo pipefail

repository="https://github.com/sjsreehari/zerra"
folder="${ZERRA_DIR:-$HOME/.zerra}"

fail() { echo "error: $*" >&2; exit 1; }

command -v git >/dev/null || fail "Git is not installed. See https://git-scm.com/downloads"
command -v docker >/dev/null || fail "Docker is not installed. See https://docs.docker.com/get-docker/"
docker info >/dev/null 2>&1 || fail "Docker is not running. Start it and run this again."

if [ -d "$folder/.git" ]; then
  echo "Updating $folder"
  git -C "$folder" pull --ff-only
else
  echo "Installing to $folder"
  git clone --depth 1 "$repository" "$folder"
fi

cd "$folder"
[ -f .env ] || cp .env.example .env
docker compose up --detach --build --wait --remove-orphans

if command -v npm >/dev/null; then
  (cd cli && npm ci --silent && npm run --silent build)
  echo "Command line: node $folder/cli/dist/index.js --help"
fi
echo "Dashboard:    http://localhost:3000/dashboard"
echo "Settings:     $folder/.env"
echo "Stop:         cd $folder && docker compose stop"

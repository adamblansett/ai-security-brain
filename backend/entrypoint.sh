#!/bin/sh
set -eu

# Ensure Alembic migrations (including PostgreSQL FORCE RLS policies and pgvector HNSW indexes)
# are applied before the FastAPI server accepts traffic.
alembic upgrade head

exec "$@"

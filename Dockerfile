# syntax=docker/dockerfile:1

# Python 3.12 matches `requires-python = ">=3.12"` and the CI matrix. slim (not alpine)
# because PyMuPDF and scikit-learn publish manylinux wheels for glibc and none for musl:
# alpine would force a source build of numpy 2.2.6, which fails on modern GCC (see
# docs/deployment.md, "Docker and the psycopg gap").
FROM python:3.12-slim-bookworm AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

# psycopg is absent from requirements.txt on purpose (it is a dev-only dependency):
# the local scanner never talks to PostgreSQL. The cloud image installs it itself.
# shortcut: single manifest, two images — upgrade by moving psycopg into requirements.txt
# once the cloud API is accepted as a production component.

FROM base AS local-scanner

COPY securewaste ./securewaste
ENV SECUREWASTE_STORAGE_DIR=/data/storage \
    DATABASE_PATH=/data/securewaste.db
VOLUME ["/data"]
EXPOSE 8000
CMD ["python", "-m", "flask", "--app", "securewaste", "run", "--host", "0.0.0.0", "--port", "8000"]

FROM base AS cloud-api

RUN pip install "psycopg[binary]==3.3.9"
# cloud_api.policy_repository imports securewaste.core.security_policy, which itself imports
# securewaste.core.detection.catalogue (stdlib-only). That is the whole transitive closure the
# API needs, so only these files ship. securewaste/__init__.py and core/__init__.py are
# deliberately NOT copied: the package __init__ pulls in the Flask app and the sklearn model
# pipeline, neither of which the API uses. They are replaced by empty files so the imports
# resolve without dragging the ML stack into this image.
COPY securewaste/core/detection/__init__.py ./securewaste/core/detection/__init__.py
COPY securewaste/core/detection/catalogue.py ./securewaste/core/detection/catalogue.py
COPY securewaste/core/security_policy.py ./securewaste/core/security_policy.py
RUN : > securewaste/__init__.py && : > securewaste/core/__init__.py
COPY cloud_api ./cloud_api
ENV CLOUD_API_HOST=0.0.0.0 \
    CLOUD_API_PORT=5001
EXPOSE 5001
CMD ["python", "-m", "cloud_api"]
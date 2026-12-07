FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    STREAMLIT_BROWSER_GATHER_USAGE_STATS=false \
    STREAMLIT_SERVER_HEADLESS=true

# Mises à jour de sécurité des paquets Debian (ex. libzstd1).
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Utilisateur sans privilèges : l'application ne tourne jamais en root.
RUN useradd --create-home --uid 10001 phishguard

WORKDIR /app

# Les dépendances d'abord : cette couche est mise en cache tant que requirements.txt ne change pas.
# pip est désinstallé ensuite : inutile à l'exécution, et ses dépendances embarquées
# (msgpack, urllib3) étaient signalées par Trivy.
COPY requirements.txt .
RUN pip install -r requirements.txt \
    && pip uninstall -y pip

COPY --chown=phishguard:phishguard app.py ./
COPY --chown=phishguard:phishguard src ./src
COPY --chown=phishguard:phishguard pages ./pages
COPY --chown=phishguard:phishguard samples ./samples

# Base SQLite des incidents (chemin relatif data/incidents.db) : à monter en volume.
RUN mkdir -p /app/data && chown phishguard:phishguard /app/data
VOLUME /app/data

USER phishguard

EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=3)"

CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0", "--server.port=8501"]

# ZeroSpecter - runtime image
#   docker build -t zerospecter .
#   docker run --rm -it -v "$PWD/reports:/app/reports" zerospecter \
#       https://your-site.com -m arsenal --live --yes --i-have-authorization

FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    ZEROSPECTER_HOME=/root/.zerospecter

WORKDIR /app

# Dependencies first, so the layer is cached between source changes.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Optional: bake in JavaScript rendering (--js-render). Adds ~150 MB of Chromium.
# RUN pip install --no-cache-dir "playwright>=1.44,<2" \
#  && playwright install --with-deps chromium

COPY zerospecter ./zerospecter
COPY tools ./tools
COPY start pyproject.toml README.md LICENSE ./

# Reports land in /app/reports - mount a volume there to keep them.
RUN mkdir -p /app/reports

ENTRYPOINT ["python", "-m", "zerospecter"]
CMD ["--help"]

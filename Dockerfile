FROM python:3.12-slim

LABEL maintainer="DARK IBRAHIM <https://github.com/darkibrahim193-tech>"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=5000 \
    DEBUG=false

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

RUN useradd --create-home --uid 10001 scanner \
    && mkdir -p /app/reports \
    && chown -R scanner:scanner /app
USER scanner

EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','5000')+'/health', timeout=4)"

CMD ["gunicorn", "--config", "gunicorn.conf.py", "wsgi:app"]

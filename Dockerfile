FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 SIM_ENV=production SIM_DB=/data/portal.db PORT=8000
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -r -u 10001 sim && mkdir /data && chown sim /data
COPY *.py ./
COPY templates ./templates
COPY static ./static
USER sim
VOLUME /data
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request as u;u.urlopen('http://127.0.0.1:8000/healthz')"
CMD ["python", "wsgi.py"]

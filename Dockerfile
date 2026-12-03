FROM python:3.14-slim-trixie

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/*

COPY pqc_probe.py og_card.py telemetry.py server.py ./
COPY static ./static

# Build-time verification: ensure OpenSSL 3.5+ ML-KEM-768 & CNSA 2.0 ML-KEM-1024 initialize cleanly
RUN python -c "import ssl, pqc_probe; print('Container OpenSSL:', ssl.OPENSSL_VERSION); ctx = pqc_probe._create_ssl_ctx('X25519MLKEM768:SecP384r1MLKEM1024:X25519', load_trust=True); pqc_probe.libssl.SSL_CTX_free(ctx); print('PQC smoke test PASSED')"

ENV HOST=0.0.0.0
ENV PORT=8080
ENV PREWARM_COSIGNERS=1
ENV FIREBASE_PROJECT_ID=solidify-studio

EXPOSE 8080

CMD ["python", "server.py"]

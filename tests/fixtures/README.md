Test-only certificates and keys for a TLS server on 127.0.0.1. They protect nothing and must never be
used anywhere else. Regenerate with:

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server-key.pem \
      -out server-cert.pem -days 36500 -subj "/CN=localhost" \
      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

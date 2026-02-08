# Examples

These examples show a minimal tRPC server and client using mTLS.

## Generate local mTLS certs (example only)

```bash
mkdir -p examples/certs

# Root CA
openssl genrsa -out examples/certs/ca.key 4096
openssl req -x509 -new -nodes -key examples/certs/ca.key -sha256 -days 3650 \
  -subj "/CN=JamesBotler Local CA" \
  -out examples/certs/ca.pem

# Server cert
openssl genrsa -out examples/certs/server.key 2048
openssl req -new -key examples/certs/server.key -subj "/CN=localhost" \
  -out examples/certs/server.csr
openssl x509 -req -in examples/certs/server.csr -CA examples/certs/ca.pem \
  -CAkey examples/certs/ca.key -CAcreateserial -out examples/certs/server.pem \
  -days 365 -sha256

# Client cert
openssl genrsa -out examples/certs/client.key 2048
openssl req -new -key examples/certs/client.key -subj "/CN=engine" \
  -out examples/certs/client.csr
openssl x509 -req -in examples/certs/client.csr -CA examples/certs/ca.pem \
  -CAkey examples/certs/ca.key -CAcreateserial -out examples/certs/client.pem \
  -days 365 -sha256
```

## Run

```bash
# from packages/transport-lib
pnpm install
pnpm run build
node --loader tsx examples/server.ts
```

In another terminal:

```bash
node --loader tsx examples/client.ts
```

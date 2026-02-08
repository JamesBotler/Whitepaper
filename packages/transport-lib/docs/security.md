# Security Notes

- This library enforces **mutual TLS** at the transport layer. It does not replace application‑level authorization.
- The server **requires an allowlist** (fail‑closed) to bind connections to explicit service identities.
- Service‑level authorization (e.g., binding peer identity to principals or decision records) must be implemented in the services that use this library.
- Always validate inputs with `zod` on the server and keep your tRPC routers strict.
- Consider binding requests to a **service identity** (e.g., SPIFFE ID) with `allowlist.spiffeIds`.
- Rotate certificates regularly and revoke compromised publishers or client certs.
- Prefer `TLSv1.2+` and disable legacy ciphers in your infrastructure.

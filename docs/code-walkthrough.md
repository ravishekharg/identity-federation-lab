# identity-federation-lab: code walkthrough

How to explain this project in an interview. Read it next to the code, [architecture.md](architecture.md),
[design.md](design.md) and the [runbook](runbook.md).

## 1. The 30-second version

> "One LDAP directory, one Keycloak realm federating it, and every common way an app or API trusts it: an OIDC web
> app with Authorization Code + PKCE written by hand, an API that validates JWTs itself and authorises by role,
> Kong checking tokens at the edge, a client-credentials batch job, a SAML 2.0 app with the response validation
> written out, and a partner IdP brokered over OIDC. 32 end-to-end checks run in CI, including attacks
> (tampered tokens, `alg=none`, SAML signature wrapping, replay) and a 'leaver' test that measures the stateless-
> token gap: writes are refused immediately, reads keep working for the remaining 299 seconds of token life."

## 2. File map

| File | What it does |
|---|---|
| `ldap/bootstrap.ldif` | Users and groups (the single source of identities) |
| `keycloak/company-realm.json` | LDAP federation, group → role mappers, clients (web-app, orders-api, machine-client, SAML app), partner broker |
| `keycloak/partner-realm.json` | The partner company's IdP |
| `services/web-app/app.py` | OIDC relying party, by hand: state, nonce, PKCE, back-channel code exchange, ID-token validation, BFF |
| `services/orders-api/app.py` | Resource server: JWT validation via JWKS, role checks, introspection on writes |
| `services/saml-app/app.py` | SAML SP: AuthnRequest, ACS with full response validation |
| `services/kong-config/render.py` | Kong declarative config: JWT plugin per issuer, rate limiting |
| `tests/e2e.py` | 32 checks driving real browsers' HTTP flows against the running stack |
| `tests/unit/` | 24 offline tests of token and SAML validation, including attacks |

## 3. The main flow traced: alice signs in and creates an order

1. `/login` → random `state`, `nonce`, PKCE verifier stored server-side → redirect to Keycloak with the challenge.
2. Keycloak checks alice's password with an **LDAP bind**, maps her LDAP group to role `orders-admin`.
3. `/callback` → state must match and be < 10 min old → back-channel token request with code + verifier + client
   secret → validate the ID token (JWKS signature, `iss`, `aud`, `exp`, then `nonce`) → new session id (no fixation).
   Tokens stay on the server; the browser gets only an opaque cookie (**backend-for-frontend**).
4. `POST /api/orders` → web app calls orders-api with the access token → `claims()`: key by `kid` from JWKS,
   `jwt.decode` with **RS256 only**, required claims, audience `orders-api` → `require("orders-admin", write=True)`
   → **introspection**: the IdP confirms the token is still active → 201.

## 4. Deep dives (pick one)

### a) Revocation: the stateless-token gap

A JWT can't be un-issued: local validation accepts it until `exp`. Options: short lifetimes, introspection on
every call (IdP becomes a hard dependency), or a mix. Here: reads validate locally (fast, ≤5 min staleness),
writes introspect (RFC 7662), and if the IdP can't answer, a write is **refused**. The leaver test measures it:
after alice's sessions are revoked, her write gets 401 at once; her read succeeds for the token's remaining 299 s.

### b) What each OIDC protection stops

| Mechanism | Attack it stops |
|---|---|
| `state` | CSRF on the callback (an attacker injecting their own login) |
| PKCE | a stolen authorization code being redeemed |
| `nonce` in the ID token | replay of an old ID token |
| fixed algorithm list (RS256) | `alg=none` and HS256 key-confusion |
| `aud` check | a token issued for another app being used here |
| BFF (tokens server-side) | token theft via XSS in the browser |
| new session id at login | session fixation |

### c) SAML response validation

Signature first, then read **only from the signed element** (`verified.signed_xml`); that defeats XML signature
wrapping, where an attacker adds a second unsigned assertion. Then InResponseTo (no unsolicited responses),
time window with skew, audience, recipient, and a replay cache of assertion IDs. The XML parser has entity
resolution and network access disabled (no XXE). Each attack has a unit test.

## 5. Questions you'll likely get (with short answers)

| Question | Answer |
|---|---|
| Why validate tokens in the API if Kong already does? | Defence in depth: Kong stops junk early; the API must never trust the network path, and it does role checks Kong doesn't. |
| JWKS key rotation? | PyJWKClient caches keys and refetches when a token has an unknown `kid`. |
| Why the client credentials grant for the batch job? | No user is involved; the token's `sub` is the client, and its roles come from the client's service account. |
| Brokering vs federation? | LDAP is *federated* (Keycloak reads the directory). The partner IdP is *brokered* (Keycloak trusts another IdP's login and maps its claims to local roles, here read-only). |
| What's not production-ready? | In-memory state/nonce and token stores (use Redis with TTLs), lab secrets in config, HTTP instead of TLS inside compose. |
| SAML vs OIDC? | Same realm, same users. SAML for legacy/enterprise apps (XML, POST binding); OIDC for modern web and APIs (JSON, JWTs). |

## 6. Practise before the interview

1. `docker compose up -d --build --wait && docker compose --profile test run --rm e2e` (WSL).
2. Sign in at http://localhost:8280 as alice, then bob; compare `/me` claims and what `/api/orders` POST returns.
3. Decode an access token at jwt.io-style locally (`python -c "import jwt; print(jwt.decode(t, options={'verify_signature': False}))"`).
4. **Small change to make yourself:** add a `orders-auditor` role mapped from a new LDAP group, or move `PENDING`
   and `TOKENS` to Redis with TTLs.

# SecureFin Authentication & Authorisation Prototype

For ITS68504 Secured Software Systems

This is a backend prototype of SecureFin, based on the system architecture proposed in Section 2. Secure Design and Architecture of the assignment report.

Uses the frameworks FastAPI and SQLite API.
Able to use through FastAPI's built-in Swagger page.

## Project Structure
| File | Purpose |
|---|---|
| `main.py` | Creates the app and wires in the routers and middleware | 
| `database.py`, `models.py` | SQLite engine and `User` table | 
| `schemas.py` | Request validation (email format, password length, 6-digit code) | 
| `security.py` | Argon2id hashing, TOTP helpers, AES-GCM encryption of TOTP secrets | 
| `auth.py` | `POST /register`, `POST /login` (password + TOTP), account lockout | 
| `totp_enrolment.py` | `POST /totp/enrol`, `POST /totp/confirm` | 
| `ip_velocity.py` | Per-IP login rate limit (20 per minute) | 
| `request_limits.py` | Rejects request bodies over 1 MB (413) |
| `generate_keys.py` | Creates the passphrase-encrypted RSA key pair for signing tokens | 
| `tokens.py` | Issues and verifies RS256 access tokens (15 minutes) |
| `cookies.py` | Sets and clears the session cookie | 
| `sessions.py` | Starts a session, `POST /auth/logout`, revoked-token table | 
| `authz.py` | Reads the cookie, loads the user, checks roles | 
| `accounts.py` | `Account` table and `GET /accounts/{account_id}` | 
| `admin.py` | `GET /admin/audit/verify` | 
| `audit.py` | Hash-chained, append-only audit log | 
| `errors.py` | Generic error responses; details go to `logs/securefin.log` | 
| `security_headers.py` | Adds the HSTS header to every response |
| `seed_demo.py` | Creates demo users and accounts | 
| `test_member_b.py` | Automated tests for the session and authorisation controls | 
| `test_security.py`, `test_schemas.py`, `test_database.py` | Check scripts for hashing, validation and parameterised queries | 

## Setup Guide

### 1. Create a virtual environment and install necessary packages

Windows (PowerShell or Git Bash):

```bash
python -m venv .venv
.venv\Scripts\activate          
pip install -r requirements.txt
```

### 2. Create `.env`

Copy `.env.example` to `.env` and fill in the values. End the file with a newline.

```bash
#This line generates the TOTP_ENCRYPTION_KEY, paste it into the .env placeholders
python -c "import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
#This line generates the JWT_KEY_PASSPHRASE. Paste into .env placeholder
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

### 3. Generate

```bash
python generate_keys.py
```
This writes `keys/jwt_private.pem` (encrypted with your passphrase) and `keys/jwt_public.pem`.
To replace existing keys, run it again with `--force`.


### 4. Create a TLS certificate for localhost

With [mkcert](https://github.com/FiloSottile/mkcert) (no browser warning):

```bash
mkcert -install
mkcert -cert-file keys/tls_cert.pem -key-file keys/tls_key.pem localhost 127.0.0.1
```

OR with OpenSSL (the browser will warn that the certificate is self-signed):

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout keys/tls_key.pem -out keys/tls_cert.pem \
  -subj "//CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

Use `//CN=localhost` in Git Bash on Windows and `/CN=localhost` on macOS or Linux.

### 5. Create demo data
1. Download the Google Authentication App on your mobile device.

2. Run the following command and take note of the values printed 
```bash
python seed_demo.py
```

The demo data looks like the following:
| User | Role | Account |
|---|---|---|
| alice@example.com | Customer | id 1 (1000-0001-0001) |
| bob@example.com | Customer | id 2 (1000-0002-0002) |
| admin@example.com | SystemAdministrator | — |

3. Each user's password and TOTP setup key are printed **once**. Save them somewhere private, then add each key to
Google Authenticator App (+ → Enter a setup key → Time-based). If the demo users already exist without TOTP,
running the script again adds TOTP to them and leaves their passwords unchanged.
The admin can only be created by this script, because `/register` always assigns the Customer role.

### 6. Run the server over HTTPS

```bash
uvicorn main:app --host 127.0.0.1 --port 8443 \
  --ssl-keyfile keys/tls_key.pem --ssl-certfile keys/tls_cert.pem
```

Then open **https://localhost:8443/docs**.

---

## API endpoints

| Method | Path | Who can call it |
|---|---|---|
| POST | `/register` | Anyone (creates a Customer) |
| POST | `/totp/enrol` | Registered users with their password (until TOTP is on) |
| POST | `/totp/confirm` | Registered users with their password and a code |
| POST | `/login` | Anyone (email, password and TOTP code) |
| POST | `/auth/logout` | Logged-in users |
| GET | `/accounts/{account_id}` | Customers, and only for their own account |
| GET | `/admin/audit/verify` | SystemAdministrator |

Error responses are deliberately generic:

| Status | Meaning |
|---|---|
| 401 | No session, or the session is invalid or expired |
| 403 | Logged in but not allowed. This is also returned for accounts that don't exist, so account IDs can't be guessed. |
| 422 | Invalid input. The field name is shown but the value you sent is not echoed back. |
| 500 | Unexpected error. Only an `error_id` is returned; the details are in `logs/securefin.log`. |

---

## Testing

```bash
pytest test_member_b.py -v        # session and authorisation controls
python test_security.py           # Argon2id hashing
python test_schemas.py            # input validation
python test_database.py           # parameterised query with an injection string
```

`test_member_b.py` uses its own temporary database, so it doesn't touch `securefin.db`.

---

## Demo walkthrough (Swagger)

1. `POST /login` as Alice with her password and TOTP code. The response sets the `access_token` cookie.
2. `GET /accounts/1` returns 200 with Alice's balance.
3. `GET /accounts/2` (Bob's) and `GET /accounts/999` (doesn't exist) both return the same 403.
4. `GET /admin/audit/verify` returns 403 for Alice. Log in as the admin and it returns 200 with `"valid": true`.
5. In DevTools → Application → Cookies, `access_token` shows HttpOnly, Secure and SameSite=Strict.
   Running `document.cookie` in the Console returns `""`.
6. `POST /auth/logout`, then `GET /accounts/1` again: 401.

---

### New user (not from the seed script)

1. `POST /register` with an email and a 12+ character password.
2. `POST /totp/enrol` with the same email and password. Add the returned `secret` to your authenticator app.
3. `POST /totp/confirm` with the email, password and the current 6-digit `code`.
4. `POST /login` with the email, password and a fresh code.

---

## Q2 design vs prototype

| Q2 control | In this prototype | Status |
|---|---|---|
| RS256-signed JWT, 15-minute lifetime | `tokens.py` | Implemented |
| Secure, HttpOnly, SameSite=Strict cookie | `cookies.py` | Implemented |
| RBAC + ownership (ABAC) check | `authz.py`, `accounts.py` | Implemented |
| Generic error messages | `errors.py` | Implemented |
| Signing key in an HSM/KMS | Passphrase-encrypted key file | Simplified |
| Token revocation in Redis | `revoked_tokens` table in SQLite | Simplified |
| Audit log in WORM storage | SHA-256 hash chain + SQLite triggers that block UPDATE and DELETE | Simplified |
| TLS 1.3 + HSTS | uvicorn TLS (negotiates 1.3, still accepts 1.2) + HSTS header | Simplified |
| 7-day refresh token with rotation | Not built; users log in again after 15 minutes | Deferred |

## Known limitations

- The rate limiter trusts the `X-Forwarded-For` header. It is kept to make testing easier, and a client could spoof it.
- Rate-limit counters are kept in memory and reset when the server restarts.
- The size limit reads the whole request body before checking its length.
- `/register` (409) and the lockout response (423) still reveal that an account exists.
- `TOTP_ENCRYPTION_KEY` must stay the same once users are enrolled. Changing it makes every stored TOTP secret unreadable.
- SQLite allows only one writer at a time, so `audit.log_event()` must be called after `session.commit()`.

import secrets

from sqlalchemy import select

import main
from accounts import Account
from authz import Role
from database import SessionLocal
from models import User
from security import encrypt_totp_secret, generate_totp_secret, generate_totp_uri, hash_password

DEMO_USERS = [
    ("alice@example.com", Role.CUSTOMER, "1000-0001-0001", 1250075),
    ("bob@example.com", Role.CUSTOMER, "1000-0002-0002", 380010),
    ("admin@example.com", Role.ADMIN, None, None),
]

def enrol_totp(user: User) -> str: #this function generates a TOTP secret to user and returns plain secret to print once
    secret = generate_totp_secret()
    user.totp_secret_encrypted = encrypt_totp_secret(secret)
    user.totp_enabled = True
    return secret

with SessionLocal() as db:
    for email, role, account_number, balance_sen in DEMO_USERS:
        user = db.scalar(select(User).where(User.email == email))

        password = secrets.token_urlsafe(12)
        if user is None:
            user = User(email=email, password_hash=hash_password(password), role=role)
            db.add(user)
            db.flush()
            if account_number:
                db.add(Account(owner_id=user.id, account_number=account_number, balance_sen=balance_sen))
        else:
            # Demo users are reset on every run, so the new password can be printed
            user.password_hash = hash_password(password)

        secret = enrol_totp(user)
        print(f"\n{role} id={user.id}  {email}")
        print(f"  password : {password}")
        print(f"  TOTP key : {secret}   (Google Authenticator > + > Enter a setup key, time-based)")
        print(f"  TOTP URI : {generate_totp_uri(secret, email)}")
    db.commit()

print("\nThe passwords and TOTP keys above are shown once. Do not share them.")
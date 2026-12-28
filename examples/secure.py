# Secure examples — the fixed version of each snippet in vulnerable.py.
# Run the scanner against this file:  python scanner.py examples/secure.py
# It should report no findings.

import hashlib
import os
import sqlite3
import subprocess
from html import escape

import yaml
from argon2 import PasswordHasher

# --- A04 / A07: secrets come from the environment, passwords use Argon2 -----
SECRET_KEY = os.environ["SECRET_KEY"]  # set at deploy time, never in code

ph = PasswordHasher()
password_hash = ph.hash("hunter2")  # Argon2, adaptive and salted

# --- A05: Injection ---------------------------------------------------------
# Parameterized query: data stays data, never becomes SQL.
def get_user(username):
    conn = sqlite3.connect("app.db")
    return conn.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchall()

# Parameterized in every form: concatenation, Django, SQLAlchemy.
def get_user_by_id(user_id):
    conn = sqlite3.connect("app.db")
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchall()

def get_user_raw(username):
    from django.contrib.auth.models import User
    return User.objects.raw("SELECT * FROM auth_user WHERE username = %s", [username])

def get_user_text(user_id):
    from sqlalchemy import text
    stmt = text("SELECT * FROM users WHERE id = :id")
    return session.execute(stmt, {"id": user_id})

# No shell: arguments passed as a list.
def ping(host):
    subprocess.run(["ping", "-c", "1", host], shell=False)

# --- A08: Software or Data Integrity Failures -------------------------------
# Safe deserialization only; never unpickle untrusted data.
def load_config(text):
    return yaml.safe_load(text)

# --- A02: Security Misconfiguration ------------------------------------------
DEBUG = False  # debug off in production

# --- A10: Mishandling of Exceptional Conditions ------------------------------
# Fail closed: on error, deny access and log what happened.
import logging

logger = logging.getLogger(__name__)


def is_admin(user):
    try:
        return user["role"] == "admin"
    except (KeyError, TypeError) as exc:
        logger.warning("admin check failed: %s", exc)
        return False  # fail closed


def read_settings():
    try:
        return open("settings.json").read()
    except OSError as exc:
        logger.error("could not read settings: %s", exc)
        raise

# --- A04: encrypted traffic --------------------------------------------------
API_URL = "https://api.example.com/data"

# --- A01: Broken Access Control ----------------------------------------------
# Every route checks authorization AND record ownership.
# (Flask is used here as the example framework; the file is for the scanner,
# not for running.)
from flask import Flask, abort

app = Flask(__name__)


@app.route("/admin/users/<user_id>")
@login_required
def view_user(user_id):
    if current_user.id != user_id and not current_user.is_admin:
        abort(403)  # deny by default
    return {"user": escape(user_id)}

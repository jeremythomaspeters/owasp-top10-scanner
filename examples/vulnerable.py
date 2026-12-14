# Vulnerable examples — DO NOT USE IN PRODUCTION
# Each snippet below demonstrates one OWASP Top 10 (2025) weakness.
# Run the scanner against this file:  python scanner.py examples/vulnerable.py
# Every snippet here should produce a finding.

import hashlib
import os
import pickle
import sqlite3
import subprocess

import yaml

# --- A04: Cryptographic Failures -------------------------------------------
# Weak hash + hardcoded secret.
SECRET_KEY = "super-secret-key-123"  # A07 too: hardcoded session secret
password_hash = hashlib.md5(b"hunter2").hexdigest()  # A04: MD5

# --- A05: Injection ---------------------------------------------------------
# SQL built by formatting user input straight into the query.
def get_user(username):
    conn = sqlite3.connect("app.db")
    query = f"SELECT * FROM users WHERE username = '{username}'"
    return conn.execute(query).fetchall()  # A05: SQL injection

# SQL built by concatenation.
def get_user_by_id(user_id):
    conn = sqlite3.connect("app.db")
    return conn.execute("SELECT * FROM users WHERE id = " + user_id).fetchall()  # A05: SQL injection

# Django .raw() with % formatting.
def get_user_raw(username):
    from django.contrib.auth.models import User
    return User.objects.raw("SELECT * FROM auth_user WHERE username = '%s'" % username)  # A05: SQL injection

# SQLAlchemy text() built by concatenation.
def get_user_text(user_id):
    from sqlalchemy import text
    stmt = text("SELECT * FROM users WHERE id = " + str(user_id))
    return session.execute(stmt)  # A05: SQL injection

# Shell command with shell=True and user input.
def ping(host):
    subprocess.run(f"ping -c 1 {host}", shell=True)  # A05: command injection

# Dynamic code execution.
def run_user_code(code):
    eval(code)  # A05: code injection

# --- A08: Software or Data Integrity Failures -------------------------------
# Deserializing data you did not create.
def load_session(data):
    return pickle.loads(data)  # A08: unsafe deserialization

def load_config(text):
    return yaml.load(text)  # A08: use yaml.safe_load instead

# --- A02: Security Misconfiguration ------------------------------------------
DEBUG = True  # A02: debug mode on

# --- A10: Mishandling of Exceptional Conditions ------------------------------
# Fail open: any error while checking permission grants access.
def is_admin(user):
    try:
        return user["role"] == "admin"
    except Exception:
        return True  # A10: fail open

# Bare except hides the real error.
def read_settings():
    try:
        return open("settings.json").read()
    except:  # A10: bare except
        pass

# --- A04: plain HTTP ---------------------------------------------------------
API_URL = "http://api.example.com/data"  # A04: unencrypted traffic

# --- A01: Broken Access Control ----------------------------------------------
# A route with no authorization check: anyone can view any user's record.
# (Flask is used here as the example framework; the file is for the scanner,
# not for running.)
from flask import Flask

app = Flask(__name__)


@app.route("/admin/users/<user_id>")  # A01: no login / ownership check
def view_user(user_id):
    return {"user": user_id}

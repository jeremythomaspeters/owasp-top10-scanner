# Secure examples — the same code as vulnerable.rb, done safely.
# Run the scanner against this file:  python scanner.py examples/secure.rb
# It should produce no findings.

require "digest"
require "json"
require "openssl"
require "yaml"

# --- A05: Injection ---------------------------------------------------------
# Parameterized query: values are bound, never interpolated into the SQL.
def get_user(username)
  User.where("username = ?", username)
end

# Arguments passed as a list — no shell interprets them.
def list_dir(dir)
  system("ls", dir)
end

def show_file(path)
  File.read(path)
end

# No eval: dispatch through an allow-list of method names.
ALLOWED_METHODS = %w[show edit].freeze

def call_method(user, method_name)
  name = ALLOWED_METHODS.include?(method_name) ? method_name : "show"
  user.public_send(name)
end

# Output escaped by default; html_safe and raw() are never used on input.
def greeting(name)
  ERB::Util.html_escape(name)
end

# --- A04: Cryptographic Failures -------------------------------------------
# Secret loaded from the environment, never committed.
SECRET_KEY = ENV.fetch("SECRET_KEY")

# SHA-256 for integrity; passwords go through bcrypt (has_secure_password).
password_hash = Digest::SHA256.hexdigest("hunter2")

# GCM with a random IV: identical plaintexts encrypt differently.
def encrypt_secret(data, key)
  cipher = OpenSSL::Cipher.new("aes-256-gcm")
  cipher.encrypt
  cipher.key = key
  cipher.iv = OpenSSL::Random.random_bytes(12)
  cipher.update(data) + cipher.final
end

# HTTPS everywhere.
API_URL = "https://api.example.com/data"

# --- A08: Software or Data Integrity Failures -------------------------------
# Safe deserialization: YAML.safe_load with an allow-list, JSON otherwise.
def load_session(data)
  JSON.parse(data)
end

def load_config(text)
  YAML.safe_load(text, permitted_classes: [Symbol])
end

# --- A01: Broken Access Control ----------------------------------------------
# CSRF protection and authentication stay on for the whole controller.
class AdminController < ApplicationController
  before_action :verify_authenticity_token
  before_action :authenticate_user!
end

# --- A02: Security Misconfiguration ------------------------------------------
# SSL enforced, and only the app's own hosts are answered for.
Rails.application.configure do
  config.force_ssl = true
  config.hosts << "example.com"
end

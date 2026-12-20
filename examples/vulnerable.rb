# Vulnerable examples — DO NOT USE IN PRODUCTION
# Each snippet below demonstrates one OWASP Top 10 (2025) weakness.
# Run the scanner against this file:  python scanner.py examples/vulnerable.rb
# Every snippet here should produce a finding.

require "digest"
require "openssl"
require "yaml"

# --- A05: Injection ---------------------------------------------------------
# SQL built by interpolating user input straight into the query.
def get_user(username)
  User.where("username = '#{username}'") # A05: SQL injection
end

# Shell command built from interpolated input (backticks and system()).
def list_dir(dir)
  `ls #{dir}` # A05: command injection
end

def show_file(path)
  system("cat #{path}") # A05: command injection
end

# Dynamic code evaluation with interpolation.
def run_user_code(code)
  instance_eval("self.#{code}") # A05: code injection
end

def run_any_code(code)
  eval(code) # A05: code injection (generic check)
end

# Unescaped output marked as safe HTML.
def greeting(name)
  "<b>#{name}</b>".html_safe # A05: XSS
end

def shout(text)
  raw("<b>#{text}</b>") # A05: XSS
end

# Method invoked by name straight from user input.
def call_method(user, params)
  user.send(params[:method]) # A05: arbitrary method call
end

# --- A04: Cryptographic Failures -------------------------------------------
# Weak hash + hardcoded secret.
SECRET_KEY = "super-secret-key-123" # A07 too: hardcoded session secret
password_hash = Digest::MD5.hexdigest("hunter2") # A04: MD5

# Block cipher in ECB mode: identical plaintext blocks encrypt identically.
def encrypt_secret(data, key)
  cipher = OpenSSL::Cipher.new("aes-256-ecb") # A04: ECB mode
  cipher.encrypt
  cipher.key = key
  cipher.update(data) + cipher.final
end

# Plain HTTP: credentials and data cross the network unencrypted.
API_URL = "http://api.example.com/data" # A04: unencrypted traffic

# --- A08: Software or Data Integrity Failures -------------------------------
# Deserializing data you did not create.
def load_session(data)
  Marshal.load(data) # A08: unsafe deserialization
end

def load_config(text)
  YAML.load(text) # A08: use YAML.safe_load instead
end

# --- A01: Broken Access Control ----------------------------------------------
# CSRF protection and authentication switched off for the controller.
class AdminController < ApplicationController
  skip_before_action :verify_authenticity_token # A01: CSRF protection skipped
  skip_before_action :authenticate_user! # A01: authentication skipped
end

# --- A02: Security Misconfiguration ------------------------------------------
# SSL not enforced, and host authorization disabled.
Rails.application.configure do
  config.force_ssl = false # A02: SSL not enforced
  config.hosts.clear # A02: host authorization disabled
end

#!/usr/bin/env python3
"""
Simple HTTPS server for SSL Stripping demonstration.
Implements a vulnerable web server with login form for credential capture demo.
"""

import os
import sys
import subprocess
from flask import Flask, request, render_template_string, redirect, url_for, session, make_response
from datetime import datetime

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.utils.config import (
    HTTPS_PORT, HTTP_PORT, CERT_FILE, KEY_FILE,
    CERT_COUNTRY, CERT_STATE, CERT_LOCALITY, CERT_ORG, CERT_COMMON_NAME,
    HSTS_ENABLED, HSTS_MAX_AGE, HSTS_INCLUDE_SUBDOMAINS
)

app = Flask(__name__)
app.secret_key = 'insecure-demo-key-do-not-use-in-production'

# Store captured credentials (for demonstration)
captured_credentials = []

# HTML Templates
HOME_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>SSL Stripping Demo - Home</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            max-width: 800px;
            margin: 50px auto;
            padding: 20px;
            background-color: #f5f5f5;
        }
        .container {
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        h1 { color: #333; }
        .secure-badge {
            display: inline-block;
            background: #4CAF50;
            color: white;
            padding: 5px 10px;
            border-radius: 4px;
            font-size: 12px;
        }
        .link-box {
            margin: 20px 0;
            padding: 15px;
            background: #e3f2fd;
            border-left: 4px solid #2196F3;
        }
        a {
            color: #2196F3;
            text-decoration: none;
            font-weight: bold;
        }
        a:hover { text-decoration: underline; }
        .info {
            margin-top: 20px;
            padding: 10px;
            background: #fff3cd;
            border-radius: 4px;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔒 Welcome to SSL Stripping Demo</h1>
        <span class="secure-badge">HTTPS Enabled</span>

        <div class="link-box">
            <h3>Available Pages:</h3>
            <ul>
                <li><a href="https://{{ server_ip }}/login">Secure Login Page (HTTPS)</a></li>
                <li><a href="http://{{ server_ip }}/login">Insecure Login Page (HTTP)</a></li>
                <li><a href="/secure">Protected Area</a></li>
            </ul>
        </div>

        <div class="info">
            <strong>ℹ️ Information:</strong>
            <p>This is a demonstration server for educational purposes.
               In a real SSL stripping attack, HTTPS links would be rewritten to HTTP by the attacker.</p>
            <p><strong>Server Time:</strong> {{ timestamp }}</p>
            <p><strong>Your IP:</strong> {{ client_ip }}</p>
        </div>
    </div>
</body>
</html>
"""

LOGIN_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>SSL Stripping Demo - Login</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            max-width: 400px;
            margin: 50px auto;
            padding: 20px;
            background-color: #f5f5f5;
        }
        .container {
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        h2 { color: #333; text-align: center; }
        .form-group {
            margin-bottom: 15px;
        }
        label {
            display: block;
            margin-bottom: 5px;
            color: #555;
            font-weight: bold;
        }
        input[type="text"],
        input[type="password"] {
            width: 100%;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 4px;
            box-sizing: border-box;
        }
        button {
            width: 100%;
            padding: 12px;
            background: #2196F3;
            color: white;
            border: none;
            border-radius: 4px;
            font-size: 16px;
            cursor: pointer;
        }
        button:hover {
            background: #0b7dda;
        }
        .protocol-indicator {
            text-align: center;
            padding: 10px;
            margin-bottom: 20px;
            border-radius: 4px;
            font-size: 14px;
        }
        .https {
            background: #c8e6c9;
            color: #2e7d32;
        }
        .http {
            background: #ffcdd2;
            color: #c62828;
        }
        .message {
            padding: 10px;
            margin-bottom: 15px;
            border-radius: 4px;
            text-align: center;
        }
        .success {
            background: #c8e6c9;
            color: #2e7d32;
        }
        .error {
            background: #ffcdd2;
            color: #c62828;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="protocol-indicator {{ 'https' if is_https else 'http' }}">
            {{ '🔒 Secure Connection (HTTPS)' if is_https else '⚠️ Insecure Connection (HTTP)' }}
        </div>

        <h2>Login</h2>

        {% if message %}
        <div class="message {{ message_type }}">
            {{ message }}
        </div>
        {% endif %}

        <form method="POST" action="{{ url_for('login') }}">
            <div class="form-group">
                <label for="username">Username:</label>
                <input type="text" id="username" name="username" required>
            </div>

            <div class="form-group">
                <label for="password">Password:</label>
                <input type="password" id="password" name="password" required>
            </div>

            <button type="submit">Login</button>
        </form>

        <p style="text-align: center; margin-top: 20px;">
            <a href="/">← Back to Home</a>
        </p>
    </div>
</body>
</html>
"""

SECURE_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>SSL Stripping Demo - Secure Area</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            max-width: 600px;
            margin: 50px auto;
            padding: 20px;
            background-color: #f5f5f5;
        }
        .container {
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        h2 { color: #2e7d32; }
        .success-box {
            background: #c8e6c9;
            padding: 15px;
            border-radius: 4px;
            margin: 20px 0;
        }
        a {
            color: #2196F3;
            text-decoration: none;
        }
        a:hover { text-decoration: underline; }
    </style>
</head>
<body>
    <div class="container">
        <h2>✅ Welcome, {{ username }}!</h2>
        <div class="success-box">
            <p>You have successfully logged in to the secure area.</p>
            <p><strong>Session ID:</strong> {{ session_id }}</p>
            <p><strong>Login Time:</strong> {{ timestamp }}</p>
        </div>
        <p><a href="/logout">Logout</a> | <a href="/">Home</a></p>
    </div>
</body>
</html>
"""


def generate_self_signed_cert():
    """Generate self-signed SSL certificate if it doesn't exist"""
    if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
        print(f"[+] Using existing certificate: {CERT_FILE}")
        return

    print("[*] Generating self-signed SSL certificate...")

    # Generate private key and certificate
    cmd = [
        "openssl", "req", "-x509", "-newkey", "rsa:4096",
        "-keyout", KEY_FILE,
        "-out", CERT_FILE,
        "-days", "365",
        "-nodes",
        "-subj", f"/C={CERT_COUNTRY}/ST={CERT_STATE}/L={CERT_LOCALITY}/O={CERT_ORG}/CN={CERT_COMMON_NAME}"
    ]

    try:
        subprocess.run(cmd, check=True, capture_output=True)
        print(f"[+] Certificate generated: {CERT_FILE}")
        print(f"[+] Private key generated: {KEY_FILE}")
    except subprocess.CalledProcessError as e:
        print(f"[-] Failed to generate certificate: {e}")
        sys.exit(1)


@app.after_request
def add_security_headers(response):
    """Add security headers (including HSTS if enabled)"""

    # Add HSTS header if enabled
    if HSTS_ENABLED and request.is_secure:
        hsts_header = f"max-age={HSTS_MAX_AGE}"
        if HSTS_INCLUDE_SUBDOMAINS:
            hsts_header += "; includeSubDomains"
        response.headers['Strict-Transport-Security'] = hsts_header

    return response


@app.route('/')
def home():
    """Home page"""
    return render_template_string(
        HOME_TEMPLATE,
        server_ip=request.host.split(':')[0],
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        client_ip=request.remote_addr
    )


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login page - captures credentials"""
    message = None
    message_type = None

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        # Log the credential capture
        timestamp = datetime.now().isoformat()
        client_ip = request.remote_addr
        protocol = "HTTPS" if request.is_secure else "HTTP"

        credential_data = {
            'timestamp': timestamp,
            'username': username,
            'password': password,
            'client_ip': client_ip,
            'protocol': protocol,
            'user_agent': request.headers.get('User-Agent', 'Unknown')
        }

        captured_credentials.append(credential_data)

        # Print to console
        print(f"\n{'='*60}")
        print(f"[!] CREDENTIAL CAPTURED!")
        print(f"{'='*60}")
        print(f"Time:     {timestamp}")
        print(f"Protocol: {protocol}")
        print(f"Client:   {client_ip}")
        print(f"Username: {username}")
        print(f"Password: {password}")
        print(f"{'='*60}\n")

        # Set session and redirect
        session['username'] = username
        session['login_time'] = timestamp
        return redirect(url_for('secure'))

    return render_template_string(
        LOGIN_TEMPLATE,
        is_https=request.is_secure,
        message=message,
        message_type=message_type
    )


@app.route('/secure')
def secure():
    """Protected page - requires login"""
    if 'username' not in session:
        return redirect(url_for('login'))

    return render_template_string(
        SECURE_TEMPLATE,
        username=session['username'],
        session_id=request.cookies.get('session', 'N/A')[:16] + '...',
        timestamp=session.get('login_time', 'Unknown')
    )


@app.route('/logout')
def logout():
    """Logout - clear session"""
    session.clear()
    return redirect(url_for('home'))


@app.route('/captured')
def show_captured():
    """Display captured credentials (for demonstration only)"""
    html = "<h1>Captured Credentials</h1>"
    html += f"<p>Total captured: {len(captured_credentials)}</p>"

    if captured_credentials:
        html += "<table border='1' cellpadding='10'>"
        html += "<tr><th>Time</th><th>Protocol</th><th>Client IP</th><th>Username</th><th>Password</th></tr>"
        for cred in captured_credentials:
            html += f"<tr>"
            html += f"<td>{cred['timestamp']}</td>"
            html += f"<td>{cred['protocol']}</td>"
            html += f"<td>{cred['client_ip']}</td>"
            html += f"<td>{cred['username']}</td>"
            html += f"<td>{cred['password']}</td>"
            html += f"</tr>"
        html += "</table>"
    else:
        html += "<p>No credentials captured yet.</p>"

    return html


def main():
    """Main function to start the server"""
    import argparse

    parser = argparse.ArgumentParser(description='HTTPS Server for SSL Stripping Demo')
    parser.add_argument('--http-only', action='store_true', help='Run HTTP server only')
    parser.add_argument('--host', default='0.0.0.0', help='Host to bind to')
    parser.add_argument('--hsts', action='store_true', help='Enable HSTS')
    args = parser.parse_args()

    if args.hsts:
        global HSTS_ENABLED
        HSTS_ENABLED = True
        print("[*] HSTS enabled")

    if args.http_only:
        print(f"[*] Starting HTTP server on {args.host}:{HTTP_PORT}")
        app.run(host=args.host, port=HTTP_PORT, debug=False)
    else:
        # Generate certificate for HTTPS
        generate_self_signed_cert()

        print(f"[*] Starting HTTPS server on {args.host}:{HTTPS_PORT}")
        print(f"[*] Certificate: {CERT_FILE}")
        print(f"[*] Private key: {KEY_FILE}")
        print(f"[*] HSTS: {'Enabled' if HSTS_ENABLED else 'Disabled'}")
        print("[*] Press Ctrl+C to stop\n")

        # Run HTTPS server
        app.run(
            host=args.host,
            port=HTTPS_PORT,
            ssl_context=(CERT_FILE, KEY_FILE),
            debug=False
        )


if __name__ == '__main__':
    main()

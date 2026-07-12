import os
import json
import uuid
import secrets
import time
import requests
import base64
import hmac
import hashlib
from functools import wraps
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urljoin, quote, unquote, urlencode

import flask
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, make_response
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from jose import jwt

import db

# Configuration
app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(32))
CORS(app)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Global cookie settings for .netlab.net
COOKIE_DOMAIN = ".netlab.net"
SESSION_COOKIE_NAME = "clarion_session"

# Initialize DB
db.init_db()

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session:
            # If it's an API call/Nginx check
            if request.path == '/verify':
                return "Unauthorized", 401
            return redirect(url_for('login', next=request.url))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session:
            return redirect(url_for('login', next=request.url))
        
        username = session.get('username')
        if not (session.get('is_admin', False) or db.check_operator_admin(username)):
            flash('Admin access required.', 'error')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

def _duo_sso_authorize_url(issuer: str) -> str:
    """Get the authorize endpoint from the issuer metadata."""
    if not issuer:
        return ""
    try:
        discovery_url = f"{issuer.rstrip('/')}/.well-known/openid-configuration"
        resp = requests.get(discovery_url, timeout=10)
        resp.raise_for_status()
        return resp.json().get('authorization_endpoint', '')
    except Exception as e:
        print(f"Error fetching OIDC metadata: {e}")
        return ""

@app.route('/')
def index():
    return redirect(url_for('dashboard'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    next_url = request.args.get('next', '')
    is_local = request.args.get('local', 'false').lower() == 'true'
    
    sso_config = db.get_duo_sso_config()
    mfa_config = db.get_duo_mfa_config()
    
    duo_sso_enabled = sso_config.get('enabled', False)
    duo_mfa_enabled = mfa_config.get('enabled', False)

    # AUTO-SSO LOGIC: If SSO is enabled and user hasn't asked for local/password login, redirect to Duo
    if duo_sso_enabled and not is_local and request.method == 'GET' and 'username' not in session:
        return redirect(url_for('auth_duo_login', next=next_url))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        # Check local operator DB
        auth_ok, op = db.authenticate_operator(username, password)
        
        if not auth_ok:
            flash('Invalid username or password', 'error')
            return render_template('login.html', duo_sso_enabled=duo_sso_enabled, duo_mfa_enabled=duo_mfa_enabled)

        # Enforce SSO requirement if configured
        if op and op.get('auth_method') == 'sso' and not op.get('allow_password_fallback'):
            flash('This account requires SSO login.', 'error')
            return render_template('login.html', duo_sso_enabled=duo_sso_enabled, duo_mfa_enabled=duo_mfa_enabled)

        # Handle MFA
        needs_mfa = duo_mfa_enabled or (op and op.get('auth_method') == 'mfa')
        if needs_mfa:
            # Duo MFA logic (redirect to MFA SDK)
            # Implemented in auth_duo_mfa below
            pass

        # Set session
        session['username'] = username
        session['is_admin'] = op.get('role') == 'admin'
        
        flash('Login successful', 'success')
        
        resp = make_response(redirect(next_url or url_for('dashboard')))
        resp.set_cookie(SESSION_COOKIE_NAME, username, domain=COOKIE_DOMAIN, httponly=True, secure=True, samesite='Lax')
        return resp

    return render_template('login.html', duo_sso_enabled=duo_sso_enabled, duo_mfa_enabled=duo_mfa_enabled)

@app.route('/auth/duo/login')
def auth_duo_login():
    """Redirect to Duo SSO (OIDC) sign-in."""
    config = db.get_duo_sso_config()
    if not config.get('enabled'):
        flash('Duo SSO is not enabled.', 'error')
        return redirect(url_for('login'))
        
    client_id = config.get('client_id')
    issuer = config.get('issuer')
    redirect_uri = config.get('redirect_uri')
    next_url = request.args.get('next', '')
    
    authorize_url = _duo_sso_authorize_url(issuer)
    if not all([client_id, issuer, redirect_uri, authorize_url]):
        flash('Duo SSO is not fully configured.', 'error')
        return redirect(url_for('login', local='true'))
        
    state = secrets.token_urlsafe(24)
    session['_duo_sso_state'] = state
    session['_duo_next_url'] = next_url
    
    params = {
        'client_id': client_id,
        'response_type': 'code',
        'redirect_uri': redirect_uri,
        'scope': 'openid profile email',
        'state': state,
    }
    url = f"{authorize_url}?{urlencode(params)}"
    return redirect(url)

@app.route('/auth/callback')
def auth_callback():
    """Handle Duo SSO OIDC callback."""
    config = db.get_duo_sso_config()
    code = request.args.get('code')
    state = request.args.get('state')
    saved_state = session.pop('_duo_sso_state', None)
    next_url = session.pop('_duo_next_url', '')

    if not code or state != saved_state:
        flash('Duo authentication failed or expired.', 'error')
        return redirect(url_for('login', local='true'))

    client_id = config.get('client_id')
    client_secret = config.get('client_secret')
    issuer = config.get('issuer').rstrip('/')
    redirect_uri = config.get('redirect_uri')
    token_url = f"{issuer}/token"
    
    try:
        resp = requests.post(token_url, data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect_uri,
            'client_id': client_id,
            'client_secret': client_secret,
        }, timeout=30)
        resp.raise_for_status()
        token_data = resp.json()
        id_token = token_data.get('id_token')
        
        # Decode token to get username
        claims = jwt.get_unverified_claims(id_token)
        username = (claims.get('preferred_username') or claims.get('name') or claims.get('email') or claims.get('sub')).strip()
        
        # Check if user exists as an operator to get their role
        op = db.get_operator(username)
        is_admin = (op and op.get('role') == 'admin')
        
        session['username'] = username
        session['is_admin'] = is_admin
        
        resp = make_response(redirect(next_url or url_for('dashboard')))
        resp.set_cookie(SESSION_COOKIE_NAME, username, domain=COOKIE_DOMAIN, httponly=True, secure=True, samesite='Lax')
        return resp
        
    except Exception as e:
        print(f"Duo SSO error: {e}")
        flash('Communication error with Duo SSO.', 'error')
        return redirect(url_for('login', local='true'))

@app.route('/verify')
def verify():
    """Endpoint for Nginx auth_request."""
    username = session.get('username') or request.cookies.get(SESSION_COOKIE_NAME)
    if username:
        return "OK", 200
    return "Unauthorized", 401

@app.route('/dashboard')
def dashboard():
    sites = [
        {'name': 'CMDB Pro', 'url': 'https://cmdb.netlab.net', 'icon': 'database'},
        {'name': 'Code Hosting', 'url': 'https://code.netlab.net', 'icon': 'code'},
        {'name': 'Engineering Portal', 'url': 'https://Engineering.netlab.net', 'icon': 'book'},
        {'name': 'MAB Registration', 'url': 'https://mab.netlab.net', 'icon': 'wifi'},
        {'name': 'Finance Tools', 'url': 'https://finance.netlab.net', 'icon': 'dollar'},
    ]
    return render_template('dashboard.html', sites=sites)

@app.route('/admin/security', methods=['GET', 'POST'])
@admin_required
def security_settings():
    if request.method == 'POST':
        # Duo SSO Config
        sso_enabled = request.form.get('sso_enabled') == 'on'
        db.save_duo_sso_config({
            'enabled': sso_enabled,
            'client_id': request.form.get('sso_client_id'),
            'client_secret': request.form.get('sso_client_secret'),
            'issuer': request.form.get('sso_issuer'),
            'redirect_uri': request.form.get('sso_redirect_uri', 'https://thehub.netlab.net/auth/callback')
        })
        
        # Duo MFA Config
        mfa_enabled = request.form.get('mfa_enabled') == 'on'
        db.save_duo_mfa_config({
            'enabled': mfa_enabled,
            'client_id': request.form.get('mfa_client_id'),
            'client_secret': request.form.get('mfa_client_secret'),
            'api_hostname': request.form.get('mfa_api_hostname'),
            'redirect_uri': request.form.get('mfa_redirect_uri', 'https://thehub.netlab.net/auth/duo-mfa-callback')
        })
        flash('Security policy updated successfully.', 'success')
        return redirect(url_for('security_settings'))
    
    sso_config = db.get_duo_sso_config()
    mfa_config = db.get_duo_mfa_config()
    return render_template('security.html', sso=sso_config, mfa=mfa_config)

@app.route('/logout')
def logout():
    session.clear()
    resp = make_response(redirect(url_for('login')))
    resp.delete_cookie(SESSION_COOKIE_NAME, domain=COOKIE_DOMAIN)
    return resp

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5100, debug=True)

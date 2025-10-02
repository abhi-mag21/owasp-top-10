# OWASP Top 10 Security Vulnerabilities Guide

This repository contains comprehensive information about the OWASP Top 10 web application security risks, including explanations, examples, and mitigation strategies.

## Table of Contents

1. [Broken Access Control](#1-broken-access-control)
2. [Cryptographic Failures](#2-cryptographic-failures)
3. [Injection](#3-injection)
4. [Insecure Design](#4-insecure-design)
5. [Security Misconfiguration](#5-security-misconfiguration)
6. [Vulnerable and Outdated Components](#6-vulnerable-and-outdated-components)
7. [Identification and Authentication Failures](#7-identification-and-authentication-failures)
8. [Software and Data Integrity Failures](#8-software-and-data-integrity-failures)
9. [Security Logging and Monitoring Failures](#9-security-logging-and-monitoring-failures)
10. [Server-Side Request Forgery (SSRF)](#10-server-side-request-forgery-ssrf)

---

## 1. Broken Access Control

### Meaning
Broken Access Control occurs when users can act outside of their intended permissions. This allows attackers to access unauthorized functionality or data, such as accessing other users' accounts, viewing sensitive files, or performing administrative functions.

### Example
```python
# Vulnerable Code
@app.route('/user/<user_id>/profile')
def user_profile(user_id):
    # No authorization check - any user can access any profile
    user = User.query.get(user_id)
    return render_template('profile.html', user=user)
```

### Mitigation/Remediation
```python
# Secure Code
@app.route('/user/<user_id>/profile')
@login_required
def user_profile(user_id):
    # Check if current user can access this profile
    if current_user.id != user_id and not current_user.is_admin:
        abort(403)  # Forbidden
    
    user = User.query.get_or_404(user_id)
    return render_template('profile.html', user=user)
```

**Best Practices:**
- Implement proper authorization checks
- Use role-based access control (RBAC)
- Apply principle of least privilege
- Deny by default

---

## 2. Cryptographic Failures

### Meaning
Cryptographic failures occur when sensitive data is not properly protected through encryption, or when weak cryptographic algorithms are used. This can lead to exposure of sensitive information like passwords, credit card numbers, or personal data.

### Example
```python
# Vulnerable Code - Plain text password storage
def create_user(username, password):
    user = User(username=username, password=password)  # Plain text!
    db.session.add(user)
    db.session.commit()
```

### Mitigation/Remediation
```python
# Secure Code - Proper password hashing
import bcrypt

def create_user(username, password):
    # Hash password with salt
    password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
    user = User(username=username, password_hash=password_hash)
    db.session.add(user)
    db.session.commit()

def verify_password(password, password_hash):
    return bcrypt.checkpw(password.encode('utf-8'), password_hash)
```

**Best Practices:**
- Use strong encryption algorithms (AES-256)
- Implement proper key management
- Use HTTPS for data in transit
- Hash passwords with salt using bcrypt, scrypt, or Argon2

---

## 3. Injection

### Meaning
Injection flaws occur when untrusted data is sent to an interpreter as part of a command or query. The attacker's hostile data can trick the interpreter into executing unintended commands or accessing data without proper authorization.

### Example
```python
# Vulnerable Code - SQL Injection
def get_user(user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)  # Vulnerable to SQL injection
    return cursor.fetchone()
```

### Mitigation/Remediation
```python
# Secure Code - Parameterized queries
def get_user(user_id):
    query = "SELECT * FROM users WHERE id = %s"
    cursor.execute(query, (user_id,))  # Safe from SQL injection
    return cursor.fetchone()

# Using ORM (even safer)
def get_user_orm(user_id):
    return User.query.filter_by(id=user_id).first()
```

**Best Practices:**
- Use parameterized queries or prepared statements
- Validate and sanitize all input
- Use ORM frameworks when possible
- Implement input validation and output encoding

---

## 4. Insecure Design

### Meaning
Insecure design represents missing or ineffective control design. It's different from insecure implementation - it's about the risks related to design flaws and architectural weaknesses that cannot be fixed by a perfect implementation.

### Example
```python
# Vulnerable Design - Password reset with only username
@app.route('/reset-password', methods=['POST'])
def reset_password():
    username = request.form['username']
    # Only asks for username - anyone can reset any password!
    new_password = generate_random_password()
    user = User.query.filter_by(username=username).first()
    user.password = hash_password(new_password)
    send_email(user.email, f"New password: {new_password}")
```

### Mitigation/Remediation
```python
# Secure Design - Multi-factor password reset
@app.route('/reset-password', methods=['POST'])
def reset_password():
    email = request.form['email']
    security_answer = request.form['security_answer']
    
    user = User.query.filter_by(email=email).first()
    if not user or not verify_security_answer(user, security_answer):
        return "Invalid credentials", 400
    
    # Generate secure token
    reset_token = generate_secure_token()
    user.reset_token = reset_token
    user.reset_token_expires = datetime.utcnow() + timedelta(hours=1)
    
    # Send secure reset link
    reset_link = f"https://example.com/reset/{reset_token}"
    send_email(user.email, f"Reset your password: {reset_link}")
```

**Best Practices:**
- Implement defense in depth
- Use threat modeling during design phase
- Implement proper authentication flows
- Design with security principles from the start

---

## 5. Security Misconfiguration

### Meaning
Security misconfiguration occurs when security settings are not defined, implemented, or maintained properly. This includes default configurations, incomplete configurations, open cloud storage, misconfigured HTTP headers, and verbose error messages.

### Example
```python
# Vulnerable Configuration
app = Flask(__name__)
app.config['DEBUG'] = True  # Debug mode in production!
app.config['SECRET_KEY'] = 'default_key'  # Weak secret key

@app.errorhandler(500)
def internal_error(error):
    # Exposing stack traces to users
    return f"Internal Server Error: {str(error)}", 500
```

### Mitigation/Remediation
```python
# Secure Configuration
import os
from flask import Flask

app = Flask(__name__)
app.config['DEBUG'] = False  # Never debug in production
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY')  # Strong, random key

@app.errorhandler(500)
def internal_error(error):
    # Log error internally, show generic message to user
    app.logger.error(f"Internal error: {str(error)}")
    return "Internal Server Error", 500

# Security headers
@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    return response
```

**Best Practices:**
- Remove default accounts and passwords
- Disable unnecessary features and services
- Keep software updated
- Implement proper error handling
- Use security headers

---

## 6. Vulnerable and Outdated Components

### Meaning
Components such as libraries, frameworks, and other software modules run with the same privileges as the application. If a vulnerable component is exploited, such an attack can facilitate serious data loss or server takeover.

### Example
```json
// Vulnerable package.json
{
  "dependencies": {
    "jquery": "1.4.2",  // Extremely outdated, has XSS vulnerabilities
    "express": "3.0.0", // Old version with security issues
    "lodash": "3.10.1"  // Has prototype pollution vulnerabilities
  }
}
```

### Mitigation/Remediation
```json
// Secure package.json
{
  "dependencies": {
    "jquery": "^3.6.0",    // Updated to secure version
    "express": "^4.18.0",  // Latest stable version
    "lodash": "^4.17.21"   // Patched version
  },
  "scripts": {
    "audit": "npm audit",
    "audit-fix": "npm audit fix"
  }
}
```

```bash
# Regular security auditing
npm audit
npm audit fix
npm update
```

**Best Practices:**
- Maintain inventory of all components
- Monitor security advisories
- Use dependency scanning tools
- Remove unused dependencies
- Keep components updated

---

## 7. Identification and Authentication Failures

### Meaning
Authentication and session management functions are often implemented incorrectly, allowing attackers to compromise passwords, keys, or session tokens, or to exploit other implementation flaws to assume other users' identities.

### Example
```python
# Vulnerable Authentication
@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    
    # No rate limiting - allows brute force attacks
    user = User.query.filter_by(username=username).first()
    if user and user.password == password:  # Plain text comparison
        session['user_id'] = user.id
        return redirect('/dashboard')
    return "Invalid credentials"
```

### Mitigation/Remediation
```python
# Secure Authentication
from flask_limiter import Limiter
import bcrypt
from datetime import datetime, timedelta

limiter = Limiter(app, key_func=lambda: request.remote_addr)

@app.route('/login', methods=['POST'])
@limiter.limit("5 per minute")  # Rate limiting
def login():
    username = request.form['username']
    password = request.form['password']
    
    user = User.query.filter_by(username=username).first()
    
    # Check if account is locked
    if user and user.locked_until and user.locked_until > datetime.utcnow():
        return "Account temporarily locked", 429
    
    # Secure password verification
    if user and bcrypt.checkpw(password.encode('utf-8'), user.password_hash):
        # Reset failed attempts
        user.failed_attempts = 0
        user.locked_until = None
        
        # Secure session management
        session.regenerate()  # Prevent session fixation
        session['user_id'] = user.id
        session['csrf_token'] = generate_csrf_token()
        
        return redirect('/dashboard')
    else:
        # Handle failed attempt
        if user:
            user.failed_attempts += 1
            if user.failed_attempts >= 5:
                user.locked_until = datetime.utcnow() + timedelta(minutes=15)
        
        return "Invalid credentials", 401
```

**Best Practices:**
- Implement multi-factor authentication
- Use strong password policies
- Implement account lockout mechanisms
- Secure session management
- Use HTTPS for authentication

---

## 8. Software and Data Integrity Failures

### Meaning
Software and data integrity failures relate to code and infrastructure that does not protect against integrity violations. This includes insecure CI/CD pipelines, auto-update functionality without integrity verification, and untrusted sources.

### Example
```python
# Vulnerable Auto-Update
import requests

def auto_update():
    # Downloads and executes code without verification
    update_url = "http://updates.example.com/latest.py"
    response = requests.get(update_url)
    
    # No integrity check - could be malicious code!
    with open('update.py', 'w') as f:
        f.write(response.text)
    
    exec(open('update.py').read())  # Dangerous!
```

### Mitigation/Remediation
```python
# Secure Update Process
import requests
import hashlib
import hmac

def secure_update():
    update_url = "https://updates.example.com/latest.py"  # HTTPS
    signature_url = "https://updates.example.com/latest.py.sig"
    
    # Download update and signature
    update_response = requests.get(update_url)
    signature_response = requests.get(signature_url)
    
    # Verify integrity using HMAC
    secret_key = os.environ.get('UPDATE_SECRET_KEY')
    expected_signature = hmac.new(
        secret_key.encode(),
        update_response.content,
        hashlib.sha256
    ).hexdigest()
    
    if not hmac.compare_digest(expected_signature, signature_response.text.strip()):
        raise ValueError("Update integrity check failed!")
    
    # Only execute if signature is valid
    with open('update.py', 'wb') as f:
        f.write(update_response.content)
    
    # Additional sandboxing recommended
    exec(open('update.py').read())
```

**Best Practices:**
- Use digital signatures for software updates
- Implement secure CI/CD pipelines
- Verify integrity of dependencies
- Use checksums and hashes
- Implement code signing

---

## 9. Security Logging and Monitoring Failures

### Meaning
Insufficient logging and monitoring, coupled with missing or ineffective integration with incident response, allows attackers to further attack systems, maintain persistence, pivot to more systems, and tamper, extract, or destroy data.

### Example
```python
# Vulnerable - No logging
@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    
    user = authenticate(username, password)
    if user:
        return redirect('/dashboard')
    else:
        return "Login failed"  # No logging of failed attempts
```

### Mitigation/Remediation
```python
# Secure - Comprehensive logging
import logging
from datetime import datetime

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('security.log'),
        logging.StreamHandler()
    ]
)

security_logger = logging.getLogger('security')

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    client_ip = request.remote_addr
    user_agent = request.headers.get('User-Agent')
    
    # Log login attempt
    security_logger.info(f"Login attempt - Username: {username}, IP: {client_ip}")
    
    user = authenticate(username, password)
    if user:
        # Log successful login
        security_logger.info(f"Successful login - User: {username}, IP: {client_ip}")
        return redirect('/dashboard')
    else:
        # Log failed login with details
        security_logger.warning(
            f"Failed login attempt - Username: {username}, IP: {client_ip}, "
            f"User-Agent: {user_agent}, Timestamp: {datetime.utcnow()}"
        )
        return "Login failed", 401

# Monitor for suspicious activity
def detect_brute_force():
    # Implementation to detect multiple failed attempts
    pass
```

**Best Practices:**
- Log all authentication events
- Monitor for suspicious patterns
- Implement real-time alerting
- Ensure logs are tamper-proof
- Regular log analysis and review

---

## 10. Server-Side Request Forgery (SSRF)

### Meaning
SSRF flaws occur whenever a web application is fetching a remote resource without validating the user-supplied URL. This allows an attacker to coerce the application to send a crafted request to an unexpected destination, even when protected by a firewall, VPN, or another type of network access control list.

### Example
```python
# Vulnerable Code - No URL validation
import requests

@app.route('/fetch-url', methods=['POST'])
def fetch_url():
    url = request.form['url']
    
    # Dangerous - fetches any URL without validation
    try:
        response = requests.get(url, timeout=10)
        return response.text
    except Exception as e:
        return f"Error: {str(e)}"
```

### Mitigation/Remediation
```python
# Secure Code - URL validation and whitelisting
import requests
from urllib.parse import urlparse
import ipaddress

# Whitelist of allowed domains
ALLOWED_DOMAINS = ['api.example.com', 'safe-api.com']
BLOCKED_IPS = ['127.0.0.1', '0.0.0.0', '::1']

def is_safe_url(url):
    try:
        parsed = urlparse(url)
        
        # Check protocol
        if parsed.scheme not in ['http', 'https']:
            return False
        
        # Check domain whitelist
        if parsed.netloc not in ALLOWED_DOMAINS:
            return False
        
        # Resolve and check IP
        import socket
        ip = socket.gethostbyname(parsed.hostname)
        
        # Block private/local IPs
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback:
            return False
        
        return True
    except Exception:
        return False

@app.route('/fetch-url', methods=['POST'])
def fetch_url():
    url = request.form['url']
    
    # Validate URL before making request
    if not is_safe_url(url):
        return "Invalid or unsafe URL", 400
    
    try:
        # Additional security: use timeout and size limits
        response = requests.get(
            url, 
            timeout=5,
            stream=True,
            headers={'User-Agent': 'MyApp/1.0'}
        )
        
        # Limit response size
        content = response.iter_content(chunk_size=1024)
        result = b''
        for chunk in content:
            result += chunk
            if len(result) > 1024 * 1024:  # 1MB limit
                break
        
        return result.decode('utf-8')
    except Exception as e:
        app.logger.error(f"SSRF attempt blocked: {url}")
        return "Request failed", 500
```

**Best Practices:**
- Validate and whitelist URLs
- Block requests to private IP ranges
- Use network segmentation
- Implement request size limits
- Monitor outbound requests

---

## Additional Resources

- [OWASP Official Website](https://owasp.org/)
- [OWASP Top 10 2021](https://owasp.org/Top10/)
- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)

## Contributing

Feel free to contribute to this repository by:
- Adding more examples
- Improving explanations
- Suggesting better mitigation strategies
- Reporting issues

## License

This project is licensed under the MIT License - see the LICENSE file for details.

# Token-Based Authentication System
# Using Python with Flask for the API and JWT for tokens

import os
import datetime
import hashlib
import jwt
from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24)  # In production, use a stable secret key

# Simple in-memory database for demonstration
# In production, this would be a proper database
users_db = {}
blacklisted_tokens = set()

# Token expiration time (in minutes)
TOKEN_EXPIRATION = 60

# User registration
@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    
    # Validate input
    if not data or not data.get('username') or not data.get('password'):
        return jsonify({'message': 'Username and password required'}), 400
    
    username = data.get('username')
    
    # Check if user already exists
    if username in users_db:
        return jsonify({'message': 'User already exists'}), 409
    
    # Hash the password before storing
    hashed_password = generate_password_hash(data.get('password'))
    
    # Create user in database
    users_db[username] = {
        'username': username,
        'password': hashed_password,
        'created_at': datetime.datetime.utcnow()
    }
    
    return jsonify({'message': 'User registered successfully'}), 201

# User login and token issuance
@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    
    # Validate input
    if not data or not data.get('username') or not data.get('password'):
        return jsonify({'message': 'Username and password required'}), 400
    
    username = data.get('username')
    
    # Check if user exists
    if username not in users_db:
        return jsonify({'message': 'Invalid credentials'}), 401
    
    user = users_db[username]
    
    # Verify password
    if not check_password_hash(user['password'], data.get('password')):
        return jsonify({'message': 'Invalid credentials'}), 401
    
    # Generate token
    payload = {
        'exp': datetime.datetime.utcnow() + datetime.timedelta(minutes=TOKEN_EXPIRATION),
        'iat': datetime.datetime.utcnow(),
        'sub': username,
        # Additional claims can be added here as needed
        'role': 'user'  # Example role for authorization
    }
    
    # Create the JWT token
    token = jwt.encode(
        payload,
        app.config['SECRET_KEY'],
        algorithm='HS256'
    )
    
    return jsonify({
        'message': 'Login successful',
        'token': token,
        'expires_in': TOKEN_EXPIRATION * 60  # in seconds
    }), 200

# Token validation middleware
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        
        # Get token from Authorization header
        if 'Authorization' in request.headers:
            auth_header = request.headers['Authorization']
            if auth_header.startswith('Bearer '):
                token = auth_header.split(' ')[1]
        
        if not token:
            return jsonify({'message': 'Token is missing'}), 401
        
        # Check if token is blacklisted
        if token in blacklisted_tokens:
            return jsonify({'message': 'Token has been revoked'}), 401
        
        try:
            # Decode the token
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
            current_user = users_db[data['sub']]
        except jwt.ExpiredSignatureError:
            return jsonify({'message': 'Token has expired'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'message': 'Invalid token'}), 401
        except KeyError:
            return jsonify({'message': 'User not found'}), 401
        
        return f(current_user, *args, **kwargs)
    
    return decorated

# Protected route example
@app.route('/protected', methods=['GET'])
@token_required
def protected(current_user):
    return jsonify({
        'message': 'This is a protected endpoint',
        'user': current_user['username'],
    }), 200

# Logout (token revocation)
@app.route('/logout', methods=['POST'])
@token_required
def logout(current_user):
    token = request.headers['Authorization'].split(' ')[1]
    blacklisted_tokens.add(token)
    return jsonify({'message': 'Logout successful'}), 200

# Token validation endpoint
@app.route('/validate-token', methods=['POST'])
def validate_token():
    data = request.get_json()
    
    if not data or not data.get('token'):
        return jsonify({'message': 'Token required'}), 400
    
    token = data.get('token')
    
    # Check if token is blacklisted
    if token in blacklisted_tokens:
        return jsonify({'valid': False, 'message': 'Token has been revoked'}), 200
    
    try:
        # Decode the token
        data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        return jsonify({'valid': True, 'user': data['sub']}), 200
    except jwt.ExpiredSignatureError:
        return jsonify({'valid': False, 'message': 'Token has expired'}), 200
    except jwt.InvalidTokenError:
        return jsonify({'valid': False, 'message': 'Invalid token'}), 200

if __name__ == '__main__':
    app.run(debug=True)
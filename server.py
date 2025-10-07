import os
import hashlib
import time
import secrets
from datetime import datetime, timedelta
from flask import Flask, send_from_directory, render_template, redirect, request, session, flash, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from itsdangerous import URLSafeTimedSerializer

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production')

# In-memory user database for demonstration
users_db = {}
sessions_db = {}

# Session serializer for secure token generation
serializer = URLSafeTimedSerializer(app.secret_key)

port = int(os.environ.get("PORT", 5000))

@app.route('/static/<path:path>')
def serve_static(path):
    return send_from_directory('static', path)

@app.route('/images/<path:path>')
def serve_images(path):
    return send_from_directory('images', path)

def generate_session_token(user_id):
    """Generate a secure session token for the user"""
    token_data = {
        'user_id': user_id,
        'timestamp': time.time(),
        'random': secrets.token_hex(16)
    }
    return serializer.dumps(token_data)

def validate_session_token(token):
    """Validate session token and return user_id if valid"""
    try:
        token_data = serializer.loads(token, max_age=3600)  # 1 hour expiry
        user_id = token_data.get('user_id')
        
        # Check if user still exists
        if user_id not in users_db:
            return None
            
        # Update last activity
        sessions_db[user_id] = time.time()
        return user_id
    except:
        return None

def is_authenticated():
    """Check if user is currently authenticated"""
    if 'session_token' not in session:
        return False
    
    user_id = validate_session_token(session['session_token'])
    if user_id:
        session['user_id'] = user_id
        return True
    return False

@app.route('/')
def home():
    if is_authenticated():
        return redirect('/dashboard')
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        
        if not username or not email or not password:
            flash('All fields are required', 'error')
            return render_template('auth.html', mode='register')
        
        if len(password) < 8:
            flash('Password must be at least 8 characters long', 'error')
            return render_template('auth.html', mode='register')
        
        if username in users_db:
            flash('Username already exists', 'error')
            return render_template('auth.html', mode='register')
        
        # Check if email already exists
        for user_data in users_db.values():
            if user_data['email'] == email:
                flash('Email already registered', 'error')
                return render_template('auth.html', mode='register')
        
        # Create new user
        user_id = hashlib.sha256(username.encode()).hexdigest()[:16]
        users_db[username] = {
            'id': user_id,
            'username': username,
            'email': email,
            'password_hash': generate_password_hash(password),
            'created_at': datetime.now().isoformat(),
            'last_login': None
        }
        
        flash('Registration successful! Please log in.', 'success')
        return redirect('/login')
    
    return render_template('auth.html', mode='register')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        if not username or not password:
            flash('Username and password are required', 'error')
            return render_template('auth.html', mode='login')
        
        if username not in users_db:
            flash('Invalid username or password', 'error')
            return render_template('auth.html', mode='login')
        
        user_data = users_db[username]
        
        # Timing attack vulnerability: Different response times for existing vs non-existing users
        if not check_password_hash(user_data['password_hash'], password):
            time.sleep(0.1)  # Artificial delay to make timing attack more obvious
            flash('Invalid username or password', 'error')
            return render_template('auth.html', mode='login')
        
        # Update last login
        users_db[username]['last_login'] = datetime.now().isoformat()
        
        # Create session
        session_token = generate_session_token(user_data['id'])
        session['session_token'] = session_token
        session['user_id'] = user_data['id']
        sessions_db[user_data['id']] = time.time()
        
        flash('Login successful!', 'success')
        return redirect('/dashboard')
    
    return render_template('auth.html', mode='login')

@app.route('/dashboard')
def dashboard():
    if not is_authenticated():
        flash('Please log in to access the dashboard', 'error')
        return redirect('/login')
    
    user_id = session.get('user_id')
    user_data = None
    for data in users_db.values():
        if data['id'] == user_id:
            user_data = data
            break
    
    if not user_data:
        flash('User not found', 'error')
        return redirect('/logout')
    
    return render_template('dashboard.html', user=user_data)

@app.route('/profile', methods=['GET', 'POST'])
def profile():
    if not is_authenticated():
        return redirect('/login')
    
    user_id = session.get('user_id')
    user_data = None
    for data in users_db.values():
        if data['id'] == user_id:
            user_data = data
            break
    
    if request.method == 'POST':
        new_email = request.form.get('email', '').strip()
        current_password = request.form.get('current_password', '')
        new_password = request.form.get('new_password', '')
        
        if not check_password_hash(user_data['password_hash'], current_password):
            flash('Current password is incorrect', 'error')
            return render_template('profile.html', user=user_data)
        
        if new_email and new_email != user_data['email']:
            # Check if email is already taken
            for other_user in users_db.values():
                if other_user['email'] == new_email and other_user['id'] != user_id:
                    flash('Email already in use', 'error')
                    return render_template('profile.html', user=user_data)
            user_data['email'] = new_email
        
        if new_password:
            if len(new_password) < 8:
                flash('New password must be at least 8 characters long', 'error')
                return render_template('profile.html', user=user_data)
            user_data['password_hash'] = generate_password_hash(new_password)
        
        flash('Profile updated successfully!', 'success')
        return redirect('/profile')
    
    return render_template('profile.html', user=user_data)

@app.route('/logout')
def logout():
    user_id = session.get('user_id')
    if user_id in sessions_db:
        del sessions_db[user_id]
    
    session.clear()
    flash('You have been logged out', 'info')
    return redirect('/')

@app.route('/api/user-stats')
def user_stats():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    user_id = session.get('user_id')
    user_data = None
    for data in users_db.values():
        if data['id'] == user_id:
            user_data = data
            break
    
    if not user_data:
        return jsonify({'error': 'User not found'}), 404
    
    stats = {
        'username': user_data['username'],
        'email': user_data['email'],
        'created_at': user_data['created_at'],
        'last_login': user_data['last_login'],
        'session_active': user_id in sessions_db,
        'total_users': len(users_db)
    }
    
    return jsonify(stats)

@app.route('/<path:path>')
def all_routes(path):
    return redirect('/')

if __name__ == "__main__":
    app.run(port=port)
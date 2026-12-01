from flask import Flask, render_template, request, jsonify, session, redirect, url_for, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import os
from datetime import datetime
import base64
import cv2
import hashlib
import numpy as np
from modules.face_recognition import FaceRecognition
from modules.steganography import Steganography
from modules.db import MongoDB

app = Flask(__name__)
app.secret_key = os.urandom(24)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# Initialize modules
db = MongoDB()
fr = FaceRecognition()
steg = Steganography()

# Ensure upload directory exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        
        # Check if user already exists
        if db.get_user_by_email(email):
            return render_template('register.html', error="Email already registered")
        
        # Process face data
        face_data = request.form['face_data']
        face_embedding = fr.encode_face(face_data)
        
        if face_embedding is None:
            return render_template('register.html', error="No face detected. Please try again.")
        
        # Create user
        user_id = db.create_user({
            'username': username,
            'email': email,
            'password': generate_password_hash(password),
            'face_embedding': face_embedding.tolist(),
            'created_at': datetime.now()
        })
        
        session['user_id'] = user_id
        return redirect(url_for('dashboard'))
    
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        face_data = request.form.get('face_data')
        
        user = db.get_user_by_email(email)
        
        # Fallback password login
        if face_data is None or face_data == '':
            if user and check_password_hash(user['password'], password):
                session['user_id'] = str(user['_id'])
                return redirect(url_for('dashboard'))
            return render_template('login.html', error="Invalid credentials")
        
        # Face login
        if user:
            # Verify face
            face_embedding = fr.encode_face(face_data)
            if face_embedding is not None:
                match = fr.verify_face(np.array(user['face_embedding']), face_embedding)
                if match:
                    session['user_id'] = str(user['_id'])
                    # Log login activity
                    db.add_activity(str(user['_id']), 'login', 'Face login successful')
                    return redirect(url_for('dashboard'))
            
            # Log failed attempt
            db.add_activity(str(user['_id']), 'login_failed', 'Face login failed')
            return render_template('login.html', error="Face authentication failed")
        
        return render_template('login.html', error="User not found")
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    if 'user_id' in session:
        # Log logout activity
        db.add_activity(session['user_id'], 'logout', 'User logged out')
        session.pop('user_id', None)
    return redirect(url_for('index'))

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    user_id = session['user_id']
    user = db.get_user_by_id(user_id)
    files = db.get_user_files(user_id)
    activities = db.get_user_activities(user_id, limit=10)
    
    return render_template('dashboard.html', 
                          username=user['username'], 
                          files=files, 
                          activities=activities)

@app.route('/encode', methods=['GET', 'POST'])
def encode():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    if request.method == 'POST':
        user_id = session['user_id']
        user = db.get_user_by_id(user_id)

        face_data = request.form['face_data']
        password = request.form.get('password')
        if not password or not face_data:
            return jsonify({'error': 'Both password and face are required.'}), 400

        # Face encode
        face_embedding = fr.encode_face(face_data)
        if face_embedding is None:
            return jsonify({'error': 'No face detected.'}), 400
        if not fr.verify_face(np.array(user['face_embedding']), face_embedding):
            return jsonify({'error': 'Face authentication failed.'}), 401

        face_key = fr.get_embedding_hash(np.array(user['face_embedding']))
        pass_key = hashlib.sha256(password.encode()).digest()

        cover_file = request.files['cover_file']
        secret_file = request.files.get('secret_file')
        secret_text = request.form.get('secret_text')

        cover_filename = secure_filename(cover_file.filename)
        cover_path = os.path.join(app.config['UPLOAD_FOLDER'], cover_filename)
        cover_file.save(cover_path)

        secret_data = secret_text.encode('utf-8') if secret_text else open(os.path.join(app.config['UPLOAD_FOLDER'], secure_filename(secret_file.filename)), 'rb').read()
        secret_type = 'text' if secret_text else secret_file.filename.split('.')[-1].lower()

        output_filename = f"stego_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
        output_path = os.path.join(app.config['UPLOAD_FOLDER'], output_filename)

        success = steg.embed_data(cover_path, secret_data, output_path, face_key, pass_key, secret_type)
        os.remove(cover_path)
        if success:
            db.add_file({'user_id': user_id, 'original_name': cover_filename, 'stego_name': output_filename, 'secret_type': secret_type, 'created_at': datetime.now()})
            return jsonify({'success': True, 'filename': output_filename})
        else:
            return jsonify({'error': 'Failed to encode data.'}), 500
    return render_template('encode.html')


@app.route('/decode', methods=['GET', 'POST'])
def decode():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    if request.method == 'POST':
        user_id = session['user_id']
        user = db.get_user_by_id(user_id)
        method = request.form['auth_method']
        face_key = pass_key = None

        stego_file = request.files['stego_file']
        stego_filename = secure_filename(stego_file.filename)
        stego_path = os.path.join(app.config['UPLOAD_FOLDER'], stego_filename)
        stego_file.save(stego_path)

        if method == 'face':
            face_data = request.form.get('face_data')
            if not face_data:
                os.remove(stego_path)
                return jsonify({'error': 'Face required.'}), 400
            face_embedding = fr.encode_face(face_data)
            if face_embedding is None or not fr.verify_face(np.array(user['face_embedding']), face_embedding):
                os.remove(stego_path)
                return jsonify({'error': 'Face authentication failed.'}), 401
            face_key = fr.get_embedding_hash(np.array(user['face_embedding']))
        elif method == 'password':
            password = request.form.get('password')
            if not password:
                os.remove(stego_path)
                return jsonify({'error': 'Password required.'}), 400
            pass_key = hashlib.sha256(password.encode()).digest()

        result = steg.extract_data(stego_path, face_key=face_key, password_key=pass_key)
        os.remove(stego_path)
        if result:
            secret_data, secret_type, used_method = result
            if secret_type == 'text':
                return jsonify({'success': True, 'type': 'text', 'data': secret_data.decode('utf-8')})
            else:
                filename = f"extracted_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{secret_type}"
                with open(os.path.join(app.config['UPLOAD_FOLDER'], filename), 'wb') as f:
                    f.write(secret_data)
                return jsonify({'success': True, 'type': 'file', 'data': filename})
        else:
            return jsonify({'error': 'Failed to extract data.'}), 400
    return render_template('decode.html')


@app.route('/download/<filename>')
def download_file(filename):
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], secure_filename(filename))
    if os.path.exists(file_path):
        return send_file(file_path, as_attachment=True)
    return "File not found", 404

@app.route('/delete_file/<file_id>')
def delete_file(file_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    user_id = session['user_id']
    file = db.get_file(file_id)
    
    if file and file['user_id'] == user_id:
        # Delete from filesystem
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], file['stego_name'])
        if os.path.exists(file_path):
            os.remove(file_path)
        
        # Delete from database
        db.delete_file(file_id)
        db.add_activity(user_id, 'delete', f'Deleted file: {file["original_name"]}')
    
    return redirect(url_for('dashboard'))

if __name__ == '__main__':
    app.run(debug=True)
from flask import *
import pymysql
import bcrypt
import time
import secrets
import re
from datetime import datetime, timedelta
from functools import wraps
import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

app = Flask(__name__)

# Configuration
app.secret_key = os.environ.get('SECRET_KEY') or 'your-super-secret-key-change-in-production'
app.permanent_session_lifetime = timedelta(days=7)

# Database connection helper
def get_db_connection():
    return pymysql.connect(
        host=os.environ.get('DB_HOST') or 'localhost',
        user=os.environ.get('DB_USER') or 'root',
        password=os.environ.get('DB_PASSWORD') or '',
        database=os.environ.get('DB_NAME') or 'oryxmanudb',
        cursorclass=pymysql.cursors.DictCursor
    )

# ==================== PASSWORD UTILITIES ====================

def hash_password(password):
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

def verify_password(password, hashed_password):
    return bcrypt.checkpw(password.encode('utf-8'), hashed_password.encode('utf-8'))

def validate_password_strength(password):
    errors = []
    if len(password) < 8:
        errors.append('Password must be at least 8 characters long')
    if not re.search(r'[A-Z]', password):
        errors.append('Password must contain at least one uppercase letter')
    if not re.search(r'[a-z]', password):
        errors.append('Password must contain at least one lowercase letter')
    if not re.search(r'\d', password):
        errors.append('Password must contain at least one number')
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        errors.append('Password must contain at least one special character (!@#$%^&*())')
    return errors

def generate_reset_token():
    return secrets.token_urlsafe(32)

def generate_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_urlsafe(32)
    return session['csrf_token']

def validate_csrf_token():
    form_token = request.form.get('csrf_token')
    session_token = session.get('csrf_token')
    if not form_token or not session_token or form_token != session_token:
        return False
    return True

# ==================== VALIDATION UTILITIES ====================

def validate_email(email):
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def validate_phone(phone):
    if not phone:
        return False
    phone = re.sub(r'[\s\-\(\)]', '', phone)
    patterns = [r'^254[17][0-9]{8}$', r'^0[17][0-9]{8}$', r'^[17][0-9]{8}$']
    for pattern in patterns:
        if re.match(pattern, phone):
            return True
    return False

def validate_id_number(id_number):
    if not id_number:
        return False
    patterns = [r'^[0-9]{8}$', r'^[A-Z][0-9]{8}$']
    for pattern in patterns:
        if re.match(pattern, id_number):
            return True
    return False

def validate_username(username):
    if not username:
        return False
    pattern = r'^[a-zA-Z0-9_]{3,30}$'
    return re.match(pattern, username) is not None

def sanitize_input(input_string):
    if not input_string:
        return ''
    input_string = re.sub(r'<[^>]*>', '', input_string)
    return input_string.strip()

# ==================== DECORATORS ====================

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login to access this page', 'warning')
            return redirect('/signin')
        return f(*args, **kwargs)
    return decorated_function

def vendor_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login to access this page', 'warning')
            return redirect('/signin')
        if session.get('role') != 'vendor':
            flash('Vendor access required', 'danger')
            return redirect('/')
        return f(*args, **kwargs)
    return decorated_function

login_attempts = {}

@app.context_processor
def inject_csrf_token():
    return dict(csrf_token=generate_csrf_token())

@app.after_request
def add_security_headers(response):
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    return response

# ==================== ROUTES ====================

@app.route('/')
def home():
    connection = get_db_connection()
    cursor = connection.cursor()
    categories = ['Cement', 'Mesh', 'Tiles', 'SteelBars', 'Bulbs']
    products = {}
    for category in categories:
        cursor.execute('SELECT * FROM products WHERE product_category = %s', (category,))
        products[category] = cursor.fetchall()
    connection.close()
    return render_template('home.html', **products)

@app.route('/signup', methods=['POST', 'GET'])
def signup():
    if request.method == 'POST':
        if not validate_csrf_token():
            return render_template('signup.html', error='Security validation failed. Please try again.')
        
        firstname = sanitize_input(request.form.get('firstname', ''))
        lastname = sanitize_input(request.form.get('lastname', ''))
        email = sanitize_input(request.form.get('email', ''))
        username = sanitize_input(request.form.get('username', ''))
        password1 = request.form.get('password1', '')
        password2 = request.form.get('password2', '')
        role = request.form.get('role', 'customer')
        
        errors = []
        if not validate_username(username):
            errors.append('Username must be 3-30 characters (letters, numbers, underscore)')
        if not validate_email(email):
            errors.append('Please enter a valid email address')
        password_errors = validate_password_strength(password1)
        errors.extend(password_errors)
        if password1 != password2:
            errors.append('Passwords do not match')
        
        if role == 'vendor':
            id_number = sanitize_input(request.form.get('id_number', ''))
            country = sanitize_input(request.form.get('country', ''))
            if not validate_id_number(id_number):
                errors.append('Please enter a valid ID/Passport number (8 digits or A+8 digits)')
            if not country:
                errors.append('Please enter your country')
        else:
            phone = sanitize_input(request.form.get('phone', ''))
            if not validate_phone(phone):
                errors.append('Please enter a valid Kenyan phone number (e.g., 2547XXXXXXXX)')
        
        if errors:
            return render_template('signup.html', error='<br>'.join(errors))
        
        connection = get_db_connection()
        cursor = connection.cursor()
        cursor.execute('SELECT * FROM unified_users WHERE username = %s OR email = %s', (username, email))
        if cursor.rowcount > 0:
            connection.close()
            return render_template('signup.html', error='Username or email already exists')
        
        hashed_password = hash_password(password1)
        
        if role == 'customer':
            phone = sanitize_input(request.form.get('phone', ''))
            sql = '''INSERT INTO unified_users (username, email, phone, password, role, firstname, lastname) VALUES (%s, %s, %s, %s, %s, %s, %s)'''
            data = (username, email, phone, hashed_password, role, firstname, lastname)
        else:
            id_number = sanitize_input(request.form.get('id_number', ''))
            country = sanitize_input(request.form.get('country', ''))
            sql = '''INSERT INTO unified_users (username, email, password, role, firstname, lastname, country, id_number) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)'''
            data = (username, email, hashed_password, role, firstname, lastname, country, id_number)
        
        cursor.execute(sql, data)
        connection.commit()
        connection.close()
        return render_template('signup.html', success=f'{role.capitalize()} account created successfully! Please login.')
    return render_template('signup.html')

@app.route('/signin', methods=['POST', 'GET'])
def signin():
    if request.method == 'POST':
        if not validate_csrf_token():
            return render_template('signin.html', error='Security validation failed. Please try again.')
        
        username = sanitize_input(request.form.get('username', ''))
        password = request.form.get('password', '')
        role = request.form.get('role', 'customer')
        
        client_ip = request.remote_addr
        if client_ip in login_attempts:
            attempts, first_attempt = login_attempts[client_ip]
            if attempts >= 5 and (time.time() - first_attempt) < 300:
                return render_template('signin.html', error=f'Too many failed attempts. Please wait {int(300 - (time.time() - first_attempt))} seconds')
        
        connection = get_db_connection()
        cursor = connection.cursor()
        cursor.execute('SELECT * FROM unified_users WHERE (username = %s OR email = %s) AND role = %s', (username, username, role))
        
        if cursor.rowcount == 0:
            connection.close()
            if client_ip not in login_attempts:
                login_attempts[client_ip] = [1, time.time()]
            else:
                login_attempts[client_ip][0] += 1
            return render_template('signin.html', error='Invalid credentials')
        
        user = cursor.fetchone()
        if not verify_password(password, user['password']):
            connection.close()
            if client_ip not in login_attempts:
                login_attempts[client_ip] = [1, time.time()]
            else:
                login_attempts[client_ip][0] += 1
            return render_template('signin.html', error='Invalid credentials')
        
        login_attempts.pop(client_ip, None)
        session['user_id'] = user['id']
        session['key'] = user['username']
        session['role'] = user['role']
        session['email'] = user['email']
        session['firstname'] = user.get('firstname', '')
        session.permanent = True
        
        cursor.execute('UPDATE unified_users SET last_login = NOW() WHERE id = %s', (user['id'],))
        connection.commit()
        connection.close()
        
        if user['role'] == 'vendor':
            return redirect('/vendor/dashboard')
        else:
            return redirect('/')
    return render_template('signin.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect('/signin')

@app.route('/upload', methods=['POST', 'GET'])
@vendor_required
def upload():
    if request.method == 'POST':
        if not validate_csrf_token():
            return render_template('upload.html', error='Security validation failed. Please try again.')
        
        product_name = sanitize_input(request.form.get('product_name', ''))
        product_desc = sanitize_input(request.form.get('product_desc', ''))
        product_cost = request.form.get('product_cost', '')
        product_category = request.form.get('product_category', '')
        product_image = request.files.get('product_image_name')
        
        if not product_name or not product_desc or not product_cost or not product_category:
            return render_template('upload.html', error='All fields are required')
        if not product_image:
            return render_template('upload.html', error='Please select an image')
        
        allowed_extensions = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
        if '.' in product_image.filename:
            extension = product_image.filename.rsplit('.', 1)[1].lower()
            if extension not in allowed_extensions:
                return render_template('upload.html', error='Invalid image format. Use PNG, JPG, JPEG, GIF, or WEBP')
        
        product_image.save(f'static/images/{product_image.filename}')
        
        connection = get_db_connection()
        cursor = connection.cursor()
        sql = '''INSERT INTO products(product_name, product_desc, product_cost, product_category, product_image_name, vendor_id) VALUES (%s, %s, %s, %s, %s, %s)'''
        data = (product_name, product_desc, product_cost, product_category, product_image.filename, session['user_id'])
        cursor.execute(sql, data)
        connection.commit()
        connection.close()
        return render_template('upload.html', message='Product added successfully!')
    return render_template('upload.html')

@app.route('/single_item/<product_id>')
def single(product_id):
    connection = get_db_connection()
    cursor = connection.cursor()
    cursor.execute('SELECT * FROM products WHERE product_id = %s', (product_id,))
    product = cursor.fetchone()
    connection.close()
    if not product:
        return render_template('404.html'), 404
    return render_template('single.html', product=product)

@app.route('/mpesa', methods=['POST'])
@login_required
def mpesa():
    phone = request.form.get('phone', '')
    amount = request.form.get('amount', '')
    if not validate_phone(phone):
        return render_template('mpesa_result.html', error='Invalid phone number format. Use 2547XXXXXXXX')
    try:
        import mpesa
        mpesa.stk_push(phone, amount)
        return render_template('mpesa_result.html', message='Please complete payment on your phone. We will deliver in minutes.')
    except Exception as e:
        return render_template('mpesa_result.html', error=f'Payment processing failed: {str(e)}')

@app.route('/profile')
@login_required
def profile():
    connection = get_db_connection()
    cursor = connection.cursor()
    cursor.execute('SELECT * FROM unified_users WHERE id = %s', (session['user_id'],))
    user = cursor.fetchone()
    connection.close()
    return render_template('profile.html', user=user)

@app.route('/update_profile', methods=['POST'])
@login_required
def update_profile():
    if not validate_csrf_token():
        return render_template('profile.html', error='Security validation failed. Please try again.')
    firstname = sanitize_input(request.form.get('firstname', ''))
    lastname = sanitize_input(request.form.get('lastname', ''))
    phone = sanitize_input(request.form.get('phone', ''))
    connection = get_db_connection()
    cursor = connection.cursor()
    cursor.execute('UPDATE unified_users SET firstname = %s, lastname = %s, phone = %s WHERE id = %s', (firstname, lastname, phone, session['user_id']))
    connection.commit()
    connection.close()
    flash('Profile updated successfully!', 'success')
    return redirect('/profile')

@app.route('/vendor/dashboard')
@vendor_required
def vendor_dashboard():
    connection = get_db_connection()
    cursor = connection.cursor()
    cursor.execute('SELECT * FROM products WHERE vendor_id = %s ORDER BY product_id DESC', (session['user_id'],))
    products = cursor.fetchall()
    connection.close()
    return render_template('vendor_dashboard.html', products=products)

@app.route('/edit_product/<int:product_id>', methods=['POST', 'GET'])
@vendor_required
def edit_product(product_id):
    connection = get_db_connection()
    cursor = connection.cursor()
    cursor.execute('SELECT * FROM products WHERE product_id = %s AND vendor_id = %s', (product_id, session['user_id']))
    product = cursor.fetchone()
    if not product:
        connection.close()
        flash('Product not found or you do not have permission to edit it', 'danger')
        return redirect('/vendor/dashboard')
    
    if request.method == 'POST':
        if not validate_csrf_token():
            connection.close()
            return render_template('edit_product.html', product=product, error='Security validation failed. Please try again.')
        
        product_name = sanitize_input(request.form.get('product_name', ''))
        product_desc = sanitize_input(request.form.get('product_desc', ''))
        product_cost = request.form.get('product_cost', '')
        product_category = request.form.get('product_category', '')
        stock_quantity = request.form.get('stock_quantity', 0)
        
        if not product_name or not product_desc or not product_cost or not product_category:
            connection.close()
            return render_template('edit_product.html', product=product, error='All fields are required')
        
        product_image = request.files.get('product_image_name')
        image_filename = product['product_image_name']
        
        if product_image and product_image.filename:
            allowed_extensions = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
            if '.' in product_image.filename:
                extension = product_image.filename.rsplit('.', 1)[1].lower()
                if extension not in allowed_extensions:
                    connection.close()
                    return render_template('edit_product.html', product=product, error='Invalid image format.')
            product_image.save(f'static/images/{product_image.filename}')
            image_filename = product_image.filename
        
        cursor.execute('UPDATE products SET product_name = %s, product_desc = %s, product_cost = %s, product_category = %s, product_image_name = %s, stock_quantity = %s WHERE product_id = %s AND vendor_id = %s', (product_name, product_desc, product_cost, product_category, image_filename, stock_quantity, product_id, session['user_id']))
        connection.commit()
        connection.close()
        flash('Product updated successfully!', 'success')
        return redirect('/vendor/dashboard')
    
    connection.close()
    return render_template('edit_product.html', product=product)

@app.route('/delete_product/<int:product_id>')
@vendor_required
def delete_product(product_id):
    connection = get_db_connection()
    cursor = connection.cursor()
    cursor.execute('SELECT * FROM products WHERE product_id = %s AND vendor_id = %s', (product_id, session['user_id']))
    product = cursor.fetchone()
    if not product:
        connection.close()
        flash('Product not found or you do not have permission to delete it', 'danger')
        return redirect('/vendor/dashboard')
    cursor.execute('DELETE FROM products WHERE product_id = %s AND vendor_id = %s', (product_id, session['user_id']))
    connection.commit()
    connection.close()
    flash('Product deleted successfully!', 'success')
    return redirect('/vendor/dashboard')

@app.route('/blog')
def blog():
    return render_template('blog.html')

@app.route('/about')
def about():
    return render_template('about.html')

@app.route('/forgot_password', methods=['POST', 'GET'])
def forgot_password():
    if request.method == 'POST':
        email = sanitize_input(request.form.get('email', ''))
        if not validate_email(email):
            return render_template('forgot_password.html', error='Please enter a valid email address')
        connection = get_db_connection()
        cursor = connection.cursor()
        cursor.execute('SELECT * FROM unified_users WHERE email = %s', (email,))
        user = cursor.fetchone()
        if user:
            token = generate_reset_token()
            expiry = datetime.now() + timedelta(hours=1)
            cursor.execute('UPDATE unified_users SET reset_token = %s, reset_token_expiry = %s WHERE id = %s', (token, expiry, user['id']))
            connection.commit()
            connection.close()
            return render_template('forgot_password.html', success='Password reset link sent to your email.')
        else:
            connection.close()
            return render_template('forgot_password.html', success='If an account exists, a password reset link has been sent.')
    return render_template('forgot_password.html')

@app.route('/reset_password/<token>', methods=['POST', 'GET'])
def reset_password(token):
    connection = get_db_connection()
    cursor = connection.cursor()
    cursor.execute('SELECT * FROM unified_users WHERE reset_token = %s AND reset_token_expiry > NOW()', (token,))
    user = cursor.fetchone()
    if not user:
        connection.close()
        return render_template('reset_password.html', error='Invalid or expired reset token')
    
    if request.method == 'POST':
        password1 = request.form.get('password1', '')
        password2 = request.form.get('password2', '')
        password_errors = validate_password_strength(password1)
        if password_errors:
            connection.close()
            return render_template('reset_password.html', error='<br>'.join(password_errors))
        if password1 != password2:
            connection.close()
            return render_template('reset_password.html', error='Passwords do not match')
        hashed_password = hash_password(password1)
        cursor.execute('UPDATE unified_users SET password = %s, reset_token = NULL, reset_token_expiry = NULL WHERE id = %s', (hashed_password, user['id']))
        connection.commit()
        connection.close()
        return render_template('reset_password.html', success='Password reset successfully!')
    connection.close()
    return render_template('reset_password.html', token=token)

@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_server_error(e):
    return render_template('500.html'), 500

if __name__ == '__main__':
    app.run(debug=True, port=3000)
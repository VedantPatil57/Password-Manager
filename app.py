from flask import Flask, render_template, request, redirect, url_for, session, flash
import json
import os
from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash, check_password_hash
import random
import string

app = Flask(__name__)
app.secret_key = "your_secret_key_here_replace_with_random"  # Needed for session management

# --- Encryption Functions ---

def generate_key():
    key = Fernet.generate_key()
    with open("secret.key", "wb") as key_file:
        key_file.write(key)

def load_key():
    return open("secret.key", "rb").read()

def encrypt_password(password, key):
    f = Fernet(key)
    return f.encrypt(password.encode()).decode()

def decrypt_password(encrypted_password, key):
    f = Fernet(key)
    return f.decrypt(encrypted_password.encode()).decode()

# --- User Management ---

USERS_FILE = "users.json"

def load_users():
    if os.path.exists(USERS_FILE):
        with open(USERS_FILE, "r") as f:
            return json.load(f)
    return {}

def save_users(users):
    with open(USERS_FILE, "w") as f:
        json.dump(users, f)

def register_user(username, password):
    users = load_users()
    if username in users:
        return False  # user exists
    hashed = generate_password_hash(password)
    users[username] = hashed
    save_users(users)
    return True

def verify_user(username, password):
    users = load_users()
    if username in users and check_password_hash(users[username], password):
        return True
    return False

# --- Password Data Handling (per user) ---

def get_passwords(username):
    filename = f"{username}_passwords.json"
    if os.path.exists(filename):
        with open(filename, "r") as file:
            return json.load(file)
    return {}

def save_passwords(username, passwords):
    filename = f"{username}_passwords.json"
    with open(filename, "w") as file:
        json.dump(passwords, file)

# --- Auto Password Generator ---

def generate_strong_password(length=12, use_upper=True, use_digits=True, use_symbols=True):
    chars = string.ascii_lowercase
    if use_upper:
        chars += string.ascii_uppercase
    if use_digits:
        chars += string.digits
    if use_symbols:
        chars += string.punctuation
    return ''.join(random.choice(chars) for _ in range(length))


@app.route("/")
def index():
    if "username" not in session:
        return redirect(url_for("login"))

    username = session["username"]
    key = load_key()
    passwords = get_passwords(username)
    decrypted_passwords = []

    for service, encrypted in passwords.items():
        try:
            decrypted = decrypt_password(encrypted, key)
            decrypted_passwords.append((service, decrypted))
        except:
            decrypted_passwords.append((service, "[Decryption Failed]"))

    return render_template("index.html", passwords=decrypted_passwords, username=username)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        if register_user(username, password):
            flash("Registration successful! Please login.", "success")
            return redirect(url_for("login"))
        else:
            flash("Username already exists.", "danger")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        if verify_user(username, password):
            session["username"] = username
            flash("Logged in successfully.", "success")
            return redirect(url_for("index"))
        else:
            flash("Invalid username or password.", "danger")
    return render_template("login.html")

@app.route("/start")
def start():
    return redirect(url_for("login"))

@app.route("/logout")
def logout():
    session.pop("username", None)
    flash("Logged out.", "info")
    return redirect(url_for("login"))

@app.route("/add", methods=["POST"])
def add():
    if "username" not in session:
        return redirect(url_for("login"))

    username = session["username"]
    service = request.form["service"]
    password = request.form["password"]

    key = load_key()
    encrypted = encrypt_password(password, key)

    passwords = get_passwords(username)
    passwords[service] = encrypted
    save_passwords(username, passwords)

    flash(f"Password for '{service}' added.", "success")
    return redirect(url_for("index"))

@app.route("/delete/<service>")
def delete(service):
    if "username" not in session:
        return redirect(url_for("login"))

    username = session["username"]
    passwords = get_passwords(username)
    if service in passwords:
        del passwords[service]
        save_passwords(username, passwords)
        flash(f"Deleted password for '{service}'.", "success")
    else:
        flash(f"No password found for '{service}'.", "warning")
    return redirect(url_for("index"))

@app.route("/generate_password", methods=["POST"])
def generate_password_route():
    data = request.get_json()
    length = int(data.get("length", 12))
    use_upper = data.get("use_upper", True)
    use_digits = data.get("use_digits", True)
    use_symbols = data.get("use_symbols", True)

    # Ensure at least one of each selected type
    chars = string.ascii_lowercase
    selected = [random.choice(string.ascii_lowercase)]

    if use_upper:
        chars += string.ascii_uppercase
        selected.append(random.choice(string.ascii_uppercase))
    if use_digits:
        chars += string.digits
        selected.append(random.choice(string.digits))
    if use_symbols:
        chars += string.punctuation
        selected.append(random.choice(string.punctuation))

    if length < len(selected):
        return {"error": "Length too short"}, 400

    # Fill the rest of the password
    selected += [random.choice(chars) for _ in range(length - len(selected))]
    random.shuffle(selected)
    return {"password": ''.join(selected)}


# --- Main ---

if __name__ == "__main__":
    if not os.path.exists("secret.key"):
        generate_key()
    app.run(debug=True)

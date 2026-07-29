from flask import Flask, request, redirect, session, render_template_string
import sqlite3
import bcrypt
import re
import os

app = Flask(__name__)

# Secret key used to protect session data
app.secret_key = os.environ.get("SECRET_KEY", "development-secret-key-change-me")

DATABASE = "users.db"


# Create database table if it does not already exist
def create_database():
    with sqlite3.connect(DATABASE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash BLOB NOT NULL
            )
        """)


# Basic HTML page
PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>Secure Login System</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            max-width: 500px;
            margin: 60px auto;
            padding: 20px;
        }

        input {
            width: 100%;
            padding: 10px;
            margin: 7px 0;
            box-sizing: border-box;
        }

        button {
            padding: 10px 18px;
            margin-top: 8px;
            cursor: pointer;
        }

        .message {
            margin: 15px 0;
        }

        a {
            margin-right: 12px;
        }
    </style>
</head>

<body>

    <h1>Secure Login System</h1>

    {% if message %}
        <p class="message">{{ message }}</p>
    {% endif %}

    {% if username %}

        <h2>Welcome, {{ username }}!</h2>
        <p>You are successfully logged in.</p>

        <a href="/logout">Logout</a>

    {% else %}

        <h2>{{ title }}</h2>

        <form method="POST">

            <label>Username</label>
            <input
                type="text"
                name="username"
                required
                minlength="3"
                maxlength="30"
            >

            <label>Password</label>
            <input
                type="password"
                name="password"
                required
                minlength="8"
                maxlength="100"
            >

            <button type="submit">{{ button }}</button>

        </form>

        <br>

        {% if title == "Register" %}
            <a href="/login">Already registered? Login</a>
        {% else %}
            <a href="/register">Create an account</a>
        {% endif %}

    {% endif %}

</body>
</html>
"""


# Validate username
def valid_username(username):
    return re.fullmatch(r"[A-Za-z0-9_]{3,30}", username) is not None


# Validate password
def valid_password(password):
    if len(password) < 8:
        return False

    if not re.search(r"[A-Z]", password):
        return False

    if not re.search(r"[a-z]", password):
        return False

    if not re.search(r"[0-9]", password):
        return False

    return True


@app.route("/")
def home():

    if "username" in session:
        return render_template_string(
            PAGE,
            username=session["username"],
            message=None
        )

    return redirect("/login")


@app.route("/register", methods=["GET", "POST"])
def register():

    message = None

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Input validation
        if not valid_username(username):

            message = (
                "Username must contain 3-30 letters, "
                "numbers, or underscores."
            )

        elif not valid_password(password):

            message = (
                "Password must contain at least 8 characters, "
                "including uppercase, lowercase, and a number."
            )

        else:

            # Hash password using bcrypt
            password_hash = bcrypt.hashpw(
                password.encode("utf-8"),
                bcrypt.gensalt()
            )

            try:

                with sqlite3.connect(DATABASE) as conn:

                    # Parameterized query protects against SQL injection
                    conn.execute(
                        """
                        INSERT INTO users (username, password_hash)
                        VALUES (?, ?)
                        """,
                        (username, password_hash)
                    )

                return redirect("/login")

            except sqlite3.IntegrityError:

                message = "Username already exists."

    return render_template_string(
        PAGE,
        title="Register",
        button="Create Account",
        message=message,
        username=None
    )


@app.route("/login", methods=["GET", "POST"])
def login():

    message = None

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not valid_username(username):

            message = "Invalid username or password."

        else:

            with sqlite3.connect(DATABASE) as conn:

                # Parameterized query protects against SQL injection
                user = conn.execute(
                    """
                    SELECT username, password_hash
                    FROM users
                    WHERE username = ?
                    """,
                    (username,)
                ).fetchone()

            if user and bcrypt.checkpw(
                password.encode("utf-8"),
                user[1]
            ):

                # Create authenticated session
                session.clear()
                session["username"] = user[0]

                return redirect("/")

            else:

                message = "Invalid username or password."

    return render_template_string(
        PAGE,
        title="Login",
        button="Login",
        message=message,
        username=None
    )


@app.route("/logout")
def logout():

    # Remove authenticated session
    session.clear()

    return redirect("/login")


if __name__ == "__main__":

    create_database()

    app.run(debug=True)

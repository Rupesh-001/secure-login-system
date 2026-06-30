from flask import Flask, render_template, request, redirect, session
from flask_bcrypt import Bcrypt
import sqlite3
import re

app = Flask(__name__)
app.secret_key = "secret123"

bcrypt = Bcrypt(app)


# Database
def init_db():
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fullname TEXT NOT NULL,
        username TEXT UNIQUE NOT NULL,
        phone TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        dob TEXT NOT NULL,
        password TEXT NOT NULL
    )
    """)

    conn.commit()
    conn.close()


init_db()


@app.route("/")
def home():
    if "user" in session:
        return redirect("/dashboard")

    return redirect("/login")


# REGISTER
@app.route("/register", methods=["GET", "POST"])
def register():

    message = ""

    if request.method == "POST":

        fullname = request.form["fullname"]
        username = request.form["username"]
        phone = request.form["phone"]
        email = request.form["email"]
        dob = request.form["dob"]
        password = request.form["password"]
        confirm = request.form["confirm"]

        # Password Validation
        pattern = r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&]).{8,}$'

        if not re.match(pattern, password):
            message = """
            Password must contain:
            1 Uppercase,
            1 Lowercase,
            1 Number,
            1 Special Character
            and be at least 8 characters.
            """

            return render_template(
                "register.html",
                message=message
            )

        if password != confirm:
            message = "Passwords do not match."

            return render_template(
                "register.html",
                message=message
            )

        hashed = bcrypt.generate_password_hash(
            password
        ).decode("utf-8")

        try:
            conn = sqlite3.connect("users.db")
            cursor = conn.cursor()

            cursor.execute("""
            INSERT INTO users
            (fullname, username, phone, email, dob, password)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                fullname,
                username,
                phone,
                email,
                dob,
                hashed
            ))

            conn.commit()
            conn.close()

            return redirect("/login")

        except:
            message = "Username or Email already exists."

    return render_template(
        "register.html",
        message=message
    )


# LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():

    message = ""

    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        conn = sqlite3.connect("users.db")
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        )

        user = cursor.fetchone()
        conn.close()

        if user:

            stored_password = user[6]

            if bcrypt.check_password_hash(
                stored_password,
                password
            ):

                session["user"] = user[1]
                return redirect("/dashboard")

        message = "Invalid Username or Password."

    return render_template(
        "login.html",
        message=message
    )


# DASHBOARD
@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect("/login")

    return render_template(
        "dashboard.html",
        user=session["user"]
    )


# LOGOUT
@app.route("/logout")
def logout():

    session.pop("user", None)

    return redirect("/login")


if __name__ == "__main__":
    app.run(debug=True)
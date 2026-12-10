from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3
import os
from werkzeug.security import generate_password_hash, check_password_hash
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "temporary-local-key")
def get_db():
    conn = sqlite3.connect("cybersafe.db")
    conn.row_factory = sqlite3.Row
    return conn


def create_table():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


@app.route("/")
def home():
    return render_template("base.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form["email"]
        password = request.form["password"]

        conn = get_db()

        try:
            hashed_password = generate_password_hash(password)

            conn.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (email, hashed_password)
            )

            conn.commit()
            flash("Registration successful! Please log in.")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("Email already registered.")

        finally:
            conn.close()

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"]
        password = request.form["password"]

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (email,)
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password"], password):
            session["username"] = email
            return redirect(url_for("dashboard"))

        flash("Invalid email or password.")

    return render_template("login.html")

# Suspicious Link and Message Checker
@app.route("/checker")
def checker():
    if "username" not in session:
        return redirect(url_for("login"))

    return render_template("checker.html")
@app.route("/analyze", methods=["POST"])
def analyze():
    if "username" not in session:
        return redirect(url_for("login"))

    message = request.form["message"].lower()

    warnings = []

    if "otp" in message:
        warnings.append("Never share your OTP.")

    if "password" in message:
        warnings.append("Never share your password.")

    if "urgent" in message or "immediately" in message:
        warnings.append("This message uses urgent language.")

    if "click here" in message:
        warnings.append("Be careful with suspicious links.")
    if "bank" in message or "account number" in message:
        warnings.append("Be careful with requests for banking details.")

    if "cvv" in message or "upi pin" in message:
        warnings.append("Never share your CVV or UPI PIN.")

    if "verify your account" in message or "login" in message:
        warnings.append("Check account verification and login requests carefully.")

    if "won a prize" in message or "claim your prize" in message:
        warnings.append("Be careful with unexpected prize or reward messages.")

    if "bit.ly" in message or "tinyurl" in message:
        warnings.append("Shortened links can hide the destination website.")
    if not warnings:
        warnings.append("No common warning signs detected. Still be careful.")
    warning_count = len(warnings)

    if warning_count >= 4:
        risk_level = "High Risk"
    elif warning_count >= 2:
        risk_level = "Medium Risk"
    else:
        risk_level = "Low Risk"
    return render_template(
    "result.html",
    message=message,
    warnings=warnings,
    risk_level=risk_level
)
@app.route("/quiz")
def quiz():
    if "username" not in session:
        return redirect(url_for("login"))

    return render_template("quiz.html")
@app.route("/quiz-result", methods=["POST"])
def quiz_result():
    if "username" not in session:
        return redirect(url_for("login"))

    answers = {
        "q1": "b",
        "q2": "c",
        "q3": "b",
        "q4": "a",
        "q5": "c"
    }

    score = 0

    for question, correct_answer in answers.items():
        if request.form.get(question) == correct_answer:
            score += 1

    return render_template(
        "quiz_result.html",
        score=score
    )
@app.route("/learning")
def learning():
    if "username" not in session:
        return redirect(url_for("login"))

    return render_template("learning.html")
@app.route("/dashboard")
def dashboard():
    if "username" not in session:
        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        username=session["username"]
    )


@app.route("/logout")
def logout():
    session.pop("username", None)
    return redirect(url_for("home"))


create_table()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))

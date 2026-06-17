"""Test fixture — intentionally vulnerable Python code for testing SAST detection."""

import sqlite3


def get_user_by_id(user_id):
    """VULNERABLE: SQL Injection via string formatting."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE id = {user_id}"  # CWE-89
    cursor.execute(query)
    return cursor.fetchone()


def render_profile(username):
    """VULNERABLE: XSS via unsanitized output."""
    html = f"<h1>Welcome, {username}!</h1>"  # CWE-79
    return html


def load_config(config_path):
    """VULNERABLE: Path Traversal."""
    with open(f"./configs/{config_path}.yaml") as f:  # CWE-22
        return f.read()


SECRET_KEY = "hardcoded-secret-key-12345"  # CWE-798


def run_command(filename):
    """VULNERABLE: Command Injection."""
    import subprocess
    subprocess.call(f"cat {filename}", shell=True)  # CWE-78
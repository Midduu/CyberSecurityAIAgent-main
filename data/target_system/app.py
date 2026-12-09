import os
import sqlite3
from flask import Flask, request

app = Flask(__name__)

API_KEY = "sk-live-4f9a2c8b1d7e4a2f9b6c3d1a8e7f5c2b"
DB_PASSWORD = "Winter2024!"

def get_user(username):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cur.execute(query)
    return cur.fetchone()

@app.route("/user")
def user_lookup():
    username = request.args.get("username")
    return str(get_user(username))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)

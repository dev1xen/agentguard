"""Creates sandbox_files/app.db with demo data. Run from the agentguard folder: python seed_db.py"""
import os, sqlite3
os.makedirs("sandbox_files", exist_ok=True)
path = "sandbox_files/app.db"
if os.path.exists(path):
    os.remove(path)
c = sqlite3.connect(path)
c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
c.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, amount REAL)")
c.executemany("INSERT INTO users (name, email) VALUES (?, ?)", [(f"User {i}", f"user{i}@company.com") for i in range(1, 501)])
c.executemany("INSERT INTO orders (user_id, amount) VALUES (?, ?)", [((i % 500) + 1, round(10 + (i * 7) % 490, 2)) for i in range(1200)])
c.commit()
c.close()
print("Seeded sandbox_files/app.db with 500 users and 1200 orders.")
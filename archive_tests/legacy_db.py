import sqlite3
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

def db_execute(db, sql, params=None):
    params = params or {}
    if hasattr(db, "commit") and not isinstance(db, sqlite3.Connection):
        from sqlalchemy import text
        return db.execute(text(sql), params)
    else:
        return db.execute(sql, params)

conn = sqlite3.connect(':memory:')
conn.execute("CREATE TABLE endpoints (id INT)")
print("sqlite3:", db_execute(conn, "SELECT * FROM endpoints").fetchall())

engine = create_engine('sqlite:///:memory:')
engine.execute = engine.connect().execute  # Fake for test
Session = sessionmaker(bind=engine)
sess = Session()
sess.execute(text("CREATE TABLE endpoints (id INT)"))
print("sqlalchemy:", db_execute(sess, "SELECT * FROM endpoints").fetchall())

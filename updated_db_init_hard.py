import sqlite3
import os
import hashlib

def hash_password(password):
   """ Hashes password """
   salt = os.urandom(16)
   hash_password= hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100000)
   return salt, hash_password

def create_db():
  """Creates DB connection, creates tables and inserts data."""
  db = sqlite3.connect("safe_database.db") 
  cur = db.cursor() 

  cur.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER AUTO_INCREMENT PRIMARY KEY, username TEXT UNIQUE, email TEXT);")
  users =[('admin', 'admin@example.com'),
        ('finn', 'finn@example.com'),
        ('jake', 'jake@example.com')
        ]
 
  for username, email in users:
   query= "INSERT INTO users(username, email) VALUES (?,?)"
   cur = db.cursor() 
   cur.execute(query, (username, email,))
 
  """Safer to store user details and creddentials in separate tables."""
  cur.execute("CREATE TABLE IF NOT EXISTS credentials (id INTEGER AUTO_INCREMENT PRIMARY KEY, username TEXT, salt TEXT, hashed_password BLOB);")
  credentials=[('admin', '1STwind0wup!'),
                  ('finn', 'Purp1e_B0ttle5'),
                  ('jake', '5pin_FAN@3')
                  ] 
   
  for username, password in credentials:
    result = hash_password(password)
    salt = result[0]
    hashed_password= result[1]
    query= "INSERT INTO credentials(username,salt,hashed_password) VALUES (?,?,?)"
    cur = db.cursor() 
    cur.execute(query, (username, salt, hashed_password,)) 
 
  db.commit()
  return db

if __name__=="__main__":
  db = create_db() 
import sqlite3 
import re
import hashlib
import logging

logging.basicConfig(
   filename='database_errors.log',
   level=logging.ERROR,
   format='%(asctime)s %(levelname)-8s %(message)s'
)
logger=logging.getLogger(__name__)

db = sqlite3.connect("safe_database.db") 
cur = db.cursor() 

username_pattern = re.compile(r"^[\w]{3,15}$")
password_pattern = re.compile(r"^[a-zA-Z0-9\W_]{8,}$")

def verify_password(in_password, original_salt, original_password):
   """ Verifies input password against stored password."""
   salt = original_salt
   hashed_input_password = hashlib.pbkdf2_hmac("sha256", in_password.encode("utf-8"), salt, 100000)
   if original_password == hashed_input_password:
      return True
   else:
      return False


def get_user_safe(db, in_username):
    """Returns user details."""
    global username_pattern

    try:
        """Sanitise and validate username before..."""
        clean_username = re.sub(r'[^a-zA-Z0-9\s_]', '', in_username).replace(" ", "") 
        if username_pattern.fullmatch(clean_username):
           query = "SELECT username,email FROM users WHERE username = ? LIMIT 1;"
           cur = db.cursor() 
           cur.execute(query, (clean_username,)) 
           return cur.fetchone()
        else:
           print("Error! Please enter a valid username.")
           return None
    except sqlite3.OperationalError as e:
       logger.error(f"Operational error occured: {e}", exc_info=True)
       print("Error! Please enter valid username or password.")

    except sqlite3.DatabaseError as e:
        logger.error(f"Database error occured: {e}", exc_info=True)
        print("Something went wrong. Please try again.")


def authenticate_safe(db, in_username, in_password = ''):
   """Authenticates input username and password.""" 
   
   global username_pattern
   global password_pattern

   try:
        """Sanitises and validates input username and password"""
        clean_username = re.sub(r'[^a-zA-Z0-9\s_]', '', in_username).replace(" ", "")
        if username_pattern.fullmatch(clean_username) and password_pattern.fullmatch(in_password):
           
           """Returns stored salt and hashed password to verify input password using input username to search. """
           query = "SELECT salt, hashed_password FROM credentials WHERE username = ?  LIMIT 1;"
           cur = db.cursor() 
           cur.execute(query, (clean_username,)) 
           result = cur.fetchone()
           if result is None:
               return False
           else:
               stored_salt, stored_hashed_password = result

               if verify_password(in_password, stored_salt, stored_hashed_password) is True:
                  print("Authentication Successful! Welcome.")
                  return True
               else:
                  print("Authentication Failed! Please enter correct username or password.")
                  return False

        else:
              print("Authentication Failed! Please enter correct username or password.")
              return False
              
   except sqlite3.OperationalError as e:
       logger.error(f"Operational error occured: {e}", exc_info=True)
       print("Authentication Failed! Please enter valid username or password.")
      
   except sqlite3.DatabaseError as e:
        logger.error(f"Database error occured: {e}", exc_info=True)
        print("Something went wrong. Please try again.")

if __name__== "__main__":
    input_username= input("Please input your username:")
    input_password = input("Please input your password:")
    if input_password == "":
        get_user_safe(db,input_username)
    else:
        authenticate_safe(db, input_username, input_password)
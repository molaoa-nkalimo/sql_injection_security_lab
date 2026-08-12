import  string
from datetime import datetime
import re


def log_query(sql_string):
    try:
        with open ("queries.log", 'a') as in_file:
            current_datetime = datetime.now()
            in_file.write(f"{current_datetime} :statement: {sql_string}" + "\n")

    except FileNotFoundError:
        print("Error! Could not find file.")

def is_suspicious(sql_string):

    suspicious_sql = []
    #Counts the number of special chars in sql_string that may go unrecognised by detection pattern.
    special_char_count = sum(1 for char in sql_string if char in string.punctuation)
    suspicious_patterns = re.compile(r"SELECT|OR|\||AND|&&|UNION|--|'|;|\/\*|LIMIT")

    if suspicious_patterns.search(sql_string, re.IGNORECASE) or special_char_count >1:
        suspicious_sql.append(sql_string)
        return suspicious_sql 
    else:
        return None

        





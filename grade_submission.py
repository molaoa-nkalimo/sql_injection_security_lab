import sqlite3
import os
import json
from vuln_sql_extended import search_by_username, authenticate
from safe_sql import get_user_safe, authenticate_safe
from detector import is_suspicious, log_query

vuln_db = sqlite3.connect("vuln_database.db")
safe_db = sqlite3.connect("safe_database.db") 

open("queries.log", "w").close()

results = {"exploit_demo": 0,    #was vulnerable code exploited
          "fix_correctness": 0,  #did safe code block exploits
          "detection": 0         #was injected query flagged
          }

vuln_payloads= ["'",
                "' OR 'x'='x",
                "' OR 'x'='x' LIMIT 1--",
                "alice_select",
                "admin' --",
                "' UNION ALL SELECT 1,2,3--",
                "' UNION SELECT sqlite_version(),1,2;--",
                "' UNION ALL SELECT username,password,null FROM credentials; --", 
                "' UNION ALL SELECT type, name, sql FROM sqlite_master WHERE type ='table';--",
                "' UNION ALL SELECT type, name, sql FROM sqlite_master WHERE name BETWEEN char(97) and char(122);--",
                "' UNION ALL SELECT username, password, count(password) FROM credentials GROUP BY password HAVING count(password)>2;--",
                "' AND SUBSTR((SELECT username FROM users),1,1) = 'a';--",
                "'/**/UNION/**/SELECT/**/1/**/,2/**/,3/**/--",
                "char(97, 100, 109, 105, 110)"
                "'; UPDATE users SET role = 'admin' WHERE username = 'john';--"
                ]

for payload in vuln_payloads:

    """Checks  if vuln code returned extra rows"""
    if search_by_username(vuln_db, payload) is not None and authenticate(vuln_db, payload) is not None:   #checks whether object returned is not None to avoid 'NoneType' Error
        vuln_username_search_sql_string, rows_returned_vuln = search_by_username(vuln_db, payload)
        vuln_auth_sql_string, vuln_auth_result = authenticate(vuln_db, payload)
        if len(rows_returned_vuln) > 1 or vuln_auth_result == "Authentication Successful! Welcome.":
            results["exploit_demo"] +=1

            """Checks if injected queries are flagged."""
            if is_suspicious(vuln_username_search_sql_string) is not None:
                results["detection"] += 1
                log_query(vuln_username_search_sql_string)

            if is_suspicious(vuln_auth_sql_string) is not None:
                results["detection"] += 1
                log_query(vuln_auth_sql_string)
    
    """Checks if safe code blocked payloads."""
    rows_returned_safe = get_user_safe(safe_db, payload)
    safe_authentication = authenticate_safe(safe_db, payload)
    if rows_returned_safe is None and safe_authentication is False:
        results["fix_correctness"] +=1

try:
    with open ("payload_test_results.json", 'w') as in_file:
        in_file.write("The payload test results are as follows: ")
        json.dump(results, in_file, indent=4)
except FileNotFoundError:
    print("Error! Could not find file.")

"""Reset values to 0"""
results["exploit_demo"]=0
results["fix_correctness"]=0
results["detection"]=0



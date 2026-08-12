# SQL Injection Security Lab

## Overview

This project demonstrates the exploitation, mitigation and detection of **SQL injection (SQLi)** vulnerabilities in a Python application using SQLite.

The project implements two database access approaches:
- **`vuln_sql_extended.py`** — an intentionally vulnerable implementation that constructs SQL queries using user-controlled input.
- **`safe_sql.py`** — a hardened implementation using parameterised queries, input validation and salted password hashing.

Additional components provide database initialisation, suspicious-query detection and automated testing:
- **`init_db_hard.py`** — creates and populates the hardened database.
- **`detector.py`** — detects suspicious SQL statements using heuristic pattern matching.
- **`grade_submission.py`** — automatically evaluates exploitation, mitigation and detection.

The databases contain **synthetic laboratory data** created specifically for this project. No real user credentials or personal information are used.
---

## Objectives
The objectives of this project are to:

- Demonstrate common SQL injection techniques against intentionally vulnerable code.
- Examine how dynamically constructed SQL queries can be manipulated through user input.
- Demonstrate the security consequences of SQL injection, including authentication bypass and unauthorised data retrieval.
- Implement parameterised SQL queries to prevent SQL injection.
- Apply input validation and allow-listing.
- Demonstrate secure password storage using salted PBKDF2-HMAC-SHA256 hashing.
- Implement heuristic detection of suspicious SQL statements.
- Evaluate the limitations and potential false positives of pattern-based detection.
- Develop an automated test harness for evaluating the vulnerable and hardened implementations.
---

## Project Structure

```text
.
├── vuln_sql_extended.py
├── safe_sql.py
├── init_db_hard.py
├── detector.py
├── grade_submission.py
├── README.md
└── .gitignore

```

The project also generates local database, log and test-result files during execution. Generated files such as Python bytecode and logs are excluded from version control.

1. Vulnerable Implementation
`vuln_sql_extended.py` contains intentionally vulnerable database functions for demonstrating SQL injection.
The application constructs SQL queries by directly interpolating user-controlled input into SQL statements.

For example: `query = f"SELECT id, username, email FROM users WHERE username = '{username}';"`

Authentication similarly constructs a query using the supplied username and password: `query = f"SELECT * FROM credentials WHERE username = '{username}' AND password = '{password}';"`

This design causes user input and SQL syntax to become part of the same SQL statement. Consequently, specially constructed input can modify the intended structure of the query.
The vulnerable database also intentionally stores passwords in plaintext to demonstrate the risks associated with insecure credential storage.
All credentials used by the vulnerable database are synthetic laboratory credentials.

2. SQL Injection Techniques Demonstrated
The vulnerable implementation was tested against a range of SQL injection techniques.

2.1 Error-Based SQL Injection
A single quote can cause malformed SQL syntax when directly inserted into a query. This can result in database errors being returned to the application and may expose information about the underlying database implementation.

2.2 Classic Tautology
A tautological condition can cause a WHERE clause to evaluate as true.

For example: `SELECT * FROM users WHERE username = '' OR 'x'='x';`

In the vulnerable implementation, this returned multiple records from the users table. A modified tautology was also used to demonstrate authentication bypass.

2.3 Comment-Based Injection
SQL comments can cause the remainder of a dynamically constructed statement to be ignored.
For example, supplying a username containing a comment delimiter can transform an authentication query so that the password condition is no longer evaluated.
This demonstrated authentication bypass against the vulnerable implementation.

2.4 UNION-Based Injection
UNION injection was used to combine the results of the legitimate query with additional SELECT statements.

The laboratory demonstrated:

- determining the number of columns;
- retrieving the SQLite version;
- retrieving credential information;
- enumerating database schema information;
- performing aggregate queries;
- concatenating returned values.

For example:
`SELECT * FROM users WHERE username = '' UNION ALL SELECT 1,2,3--';`
The vulnerable application returned the injected row, demonstrating that the SQL statement could be manipulated.

2.5 Boolean-Based Injection
Boolean-based injection was used to test conditions against database values.
For example, a condition can test whether a selected username begins with a particular character.
This demonstrates how information can potentially be inferred from differences between true and false query results.

2.6 Comment Obfuscation
SQL comments were inserted between SQL keywords to modify the textual representation of an injection payload.
This was used to investigate whether simple pattern-based detection could identify SQL injection when common keywords were separated by comments.

2.7 Character Encoding
SQLite character functions were tested as an alternative representation of characters.

For example: `char(97, 100, 109, 105, 110)` represents the character sequence associated with admin.
This was included to evaluate the limitations of detection mechanisms that rely on literal strings or keywords.

2.8 Stacked Queries
A stacked-query payload attempted to terminate the original SQL statement and execute a second statement.
The experiment demonstrated an important SQLite/Python limitation: the sqlite3 execute() interface does not permit multiple SQL statements to be executed through a single execute() call.
The attempted stacked query therefore generated an error rather than successfully executing the second statement. This result is retained as part of the experiment because it demonstrates the behaviour of the database interface rather than representing a successful SQL injection.

3. Hardened Implementation
safe_sql.py implements the security controls used to mitigate the SQL injection vulnerabilities.

### Parameterised Queries
The primary SQL injection defence is the use of parameterised queries.

For example:
`query = "SELECT username,email FROM users WHERE username = ? LIMIT 1;"
cur.execute(query, (clean_username,))`

The SQL statement and user-controlled value are supplied separately. The database therefore interprets the supplied username as data rather than executable SQL syntax.

Authentication also uses a parameterised query:
`query = "SELECT salt, hashed_password FROM credentials WHERE username = ? LIMIT 1;"
cur.execute(query, (clean_username,))`

Parameterisation is the principal control used to prevent SQL injection in the hardened implementation.

### Input Validation
The application additionally validates usernames against an allow-list pattern: `username_pattern = re.compile(r"^[\w]{3,15}$")`

Input is sanitised and subsequently checked against the expected format before being passed to the database. This provides an additional security and data-integrity control.
However, input sanitisation is not relied upon as the primary SQL injection defence. Parameterised queries provide the fundamental separation between SQL syntax and user-controlled data.

### Error Handling
Detailed database errors are logged locally for troubleshooting while generic messages are presented to users.
This reduces the amount of database implementation information exposed through application responses.

4. Secure Password Storage
The vulnerable database intentionally stores plaintext passwords to demonstrate an insecure credential-storage scenario.

The hardened database instead generates a unique random salt for each password: `salt = os.urandom(16)`
The password is then processed using PBKDF2-HMAC-SHA256 with 100,000 iterations.
The resulting salt and password hash are stored rather than the plaintext password.

During authentication, the supplied password is processed using the stored salt and compared against the stored hash. This prevents the database from directly exposing the original passwords if the credential table is accessed.

5. SQL Injection Detection
`detector.py` implements a heuristic SQL injection detection mechanism.

The detector uses case-insensitive regular expressions to identify suspicious SQL-related patterns, including:
- SELECT
- OR
- AND
- UNION
- LIMIT
- --
- /*
- '
- ;

The detector also considers the number of punctuation characters contained within the SQL statement.

When a suspicious SQL statement is identified, it is recorded in queries.log.
The log is reset at the beginning of a test run and then records the suspicious statements identified during that run.

Detection is not prevention. The detection mechanism is intentionally treated as a complementary control, rather than the primary SQL injection defence.
Pattern-based detection cannot reliably identify every possible SQL injection payload and can produce both false positives and false negatives.

** Parameterised queries remain the primary mitigation implemented by this project.**

6. False-Positive Analysis
Pattern-based SQL injection detection can incorrectly identify legitimate input as suspicious.

For example, a legitimate username containing a SQL keyword could trigger a detection rule. Punctuation can also cause legitimate input to be flagged.
Consequently, detection rules need to balance sensitivity against false-positive rates.

This project demonstrates why relying solely on keyword or character-based detection is insufficient for preventing SQL injection.

7. Automated Testing
`grade_submission.py` provides an automated test harness for evaluating the project.
The test harness executes the SQL injection payloads against the vulnerable and hardened implementations and records three metrics:

- **`exploit_demo`** - measures whether the vulnerable implementation demonstrated the expected exploitable behaviour.
- **`fix_correctness`** - measures whether the hardened implementation blocked the payload according to the grading criteria.
- **`detection`** - measures whether suspicious SQL statements generated during the vulnerable tests were identified by the detection mechanism.

The results are written to: `payload_test_results.json`

8. Test Results

The latest automated test run produced:

| Metric   | Result |
| -------- | -------- | 
| Exploitation demonstrated| 9 | 
| Payloads blocked by hardened implementation | 14 |
| Suspicious SQL statements detected | 18 |

The 18 detected statements correspond to the 18 records written to queries.log during the test run.

The hardened implementation blocked 14 of the tested payloads according to the current grading criteria. The remaining result is retained as part of the experimental evaluation rather than being excluded from the test results.

The results demonstrate that:
- The vulnerable implementation is susceptible to multiple forms of SQL injection.
- Parameterised queries and input validation substantially reduce the ability of the tested payloads to manipulate SQL statements.
- Heuristic detection can identify suspicious SQL patterns but should not be considered a replacement for secure query construction.

9. Security Recommendations
The following controls can further reduce SQL injection risk and database exposure.

9.1 Use parameterised queries
Parameterised queries should be the primary defence against SQL injection.

9.2 Apply allow-list input validation
Validate input according to expected data types, formats and length requirements.

9.3 Apply the principle of least privilege
Database accounts should have only the permissions required by the application. An application that requires read access should not be granted unnecessary administrative privileges.

9.4 Separate database accounts
Different applications or services should use appropriately restricted database accounts. This can limit the impact of a compromised application.

9.5 Use additional application-layer security controls
A web application firewall (WAF) can provide an additional layer of protection by monitoring and filtering suspicious traffic. However, a WAF should complement secure query construction rather than replace it.

9.6 Keep software updated
Operating systems, application dependencies and database software should be regularly patched to address known vulnerabilities.

9.7 Protect sensitive information
Passwords should never be stored in plaintext. Appropriate password hashing with a unique salt should be used to protect stored credentials.

9.8 Monitor and audit security events
Application and database logs should be monitored for unusual behaviour, repeated authentication failures and potential injection attempts.

10. Installation and Usage

- Ensure Python 3 is installed.

- Initialise the hardened database
    `python init_db_hard.py`

- Run the vulnerable implementation
    `python vuln_sql_extended.py`

- Run the hardened implementation
    `python safe_sql.py`

- Run the automated test harness
    `python grade_submission.py`

The test harness generates:
- payload_test_results.json
- queries.log
- database_errors.log

These are generated during execution and are excluded from version control.

11. Scope and Ethical Use
This project is an intentionally vulnerable security laboratory developed for educational and research purposes.
The databases and credentials used in the project are synthetic and are not intended to represent real users or real-world credentials.
The SQL injection techniques demonstrated should only be tested against systems for which explicit authorisation has been obtained.

12. References
OWASP. SQL Injection Prevention Cheat Sheet. OWASP Cheat Sheet Series.
OWASP SQL Injection Prevention Cheat Sheet
OWASP. Input Validation Cheat Sheet. OWASP Cheat Sheet Series.
OWASP Input Validation Cheat Sheet
Gonzales, M. (2025). SQL Injection Prevention: 6 Ways to Protect Your Stack. eSecurity Planet.
eSecurity Planet — SQL Injection Prevention

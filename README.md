# API Security Scanner (Java)

A Java-based API security scanner aligned with the **OWASP API Security Top 10**.  
This tool performs automated, **non-intrusive** security checks on REST APIs and integrates with **GitHub Actions** to enforce security gates in CI/CD pipelines.

---

## 🚀 Features

- **Missing Authentication Detection** (OWASP API2)
- **Insecure HTTP Headers Check** (OWASP API7)
- **CORS Misconfiguration Detection** (OWASP API8)
- **JWT Passive Validation**
  - Token structure validation
  - Missing claims detection
  - Weak algorithm detection
- **Rate-Limit Testing** (OWASP API4)
- **JSON-based Scan Reports**
- **GitHub Actions CI Integration**
  - Automatically fails builds on **HIGH** severity issues

---

## 📁 Project Structure

```text
src/main/java/com/apisecurity
├── checks      # Individual security checks
├── core        # Scanner engine and orchestration
├── http        # HTTP client abstraction
├── report      # Scan report and findings
└── App.java    # CLI entry point
````
Requirements

Java 21+ (tested with Java 25)

Maven 3.9+

Git (for CI/CD integration)

# How to Run Locally
1️)Build the Project
mvn clean compile

2️) Run a Basic Scan
java -cp target/classes com.apisecurity.App https://httpbin.org/get

3️) Run with Rate-Limit Testing
java -cp target/classes com.apisecurity.App https://httpbin.org/get --rate-test

4️) Run with JWT Validation
java -cp target/classes com.apisecurity.App https://api.example.com <JWT_TOKEN>


#Output

Scan results are saved to:

scan-report.json

Each finding includes:
1)Check name
2)Vulnerability status
3)Severity level

🔁 CI/CD Integration
This project includes a GitHub Actions workflow that:
1) Builds the project on every push and pull request
2) Runs the API security scanner automatically
3) Uploads scan-report.json as a build artifact
4) Fails the pipeline if HIGH severity vulnerabilities are detected

⚠️ A failed CI run indicates security issues were found, not a build error.

🔐 Security Philosophy
1) Passive and non-intrusive testing
2) No exploitation or brute-force attacks
3) Safe to run in CI/CD pipelines
4) Designed for early vulnerability detection

📌 Disclaimer

This tool is intended for educational and defensive security purposes only.
Always ensure you have explicit permission before scanning any API.

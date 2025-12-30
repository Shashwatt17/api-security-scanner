# API Security Scanner (Java)

A Java-based API security scanner aligned with the **OWASP API Security Top 10**.  
This tool performs **automated, non-intrusive security checks** on REST APIs and integrates with **GitHub Actions** to enforce security gates in CI/CD pipelines.

---

## 📌 Project Status

- **Version:** v1.0.0  
- **Status:** Stable Release  
- **Execution Model:** Passive, Non-Intrusive Security Analysis

---

## 🚀 Features

- **Missing Authentication Detection** (OWASP API2)
- **Insecure HTTP Headers Check** (OWASP API7)
- **CORS Misconfiguration Detection** (OWASP API8)
- **HSTS Header Validation**
- **JWT Passive Validation**
  - Token structure validation
  - Missing claims detection
  - Weak algorithm detection
- **Rate-Limit Testing** (OWASP API4)
- **Normalized Risk Scoring (0–100)**
- **JSON & HTML Scan Reports**
- **Plugin-Based Architecture**
  - Auto-discovery of checks (no manual registration)
- **GitHub Actions CI Integration**
  - Automatically fails builds on **HIGH** severity issues

---

## 🧭 OWASP API Security Coverage

| Security Check | OWASP Category |
|---------------|---------------|
| Missing Authentication | API2 – Broken Authentication |
| JWT Validation | API2 – Broken Authentication |
| Rate-Limit Testing | API4 – Lack of Resources & Rate Limiting |
| Insecure HTTP Headers | API7 – Security Misconfiguration |
| HSTS Header Missing | API7 – Security Misconfiguration |
| CORS Misconfiguration | API8 – Security Misconfiguration |

---

## 🚫 What This Tool Does NOT Do (By Design)

This scanner is intentionally **safe for CI/CD and production environments**.

- ❌ No exploitation
- ❌ No brute-force attacks
- ❌ No payload injection
- ❌ No fuzzing
- ❌ No TLS cipher cracking
- ❌ No authentication bypass attempts

These are **deliberate design choices**, not limitations.

---

## 📁 Project Structure

src/main/java/com/apisecurity
├── checks # Individual security checks (plugins)
├── core # Scanner engine and orchestration
├── http # HTTP client abstraction
├── report # JSON & HTML report generation
├── resources # Plugin registration (ServiceLoader)
└── App.java # CLI entry point


---

## ⚙️ Requirements

- **Java 21+** (tested with Java 25)
- **Maven 3.9+**
- **Git** (for CI/CD integration)

---

## ▶️ How to Run Locally

### 1️⃣ Build the Project

mvn clean compile

2️⃣ Run a Basic Scan
java -cp target/classes com.apisecurity.App https://httpbin.org/get

3️⃣ Run with Rate-Limit Testing
java -cp target/classes com.apisecurity.App https://httpbin.org/get --rate-test

4️⃣ Run with JWT Validation
java -cp target/classes com.apisecurity.App https://api.example.com <JWT_TOKEN>

📄 Output

The scanner generates:

scan-report.json – Machine-readable report

scan-report.html – Human-readable HTML report

Each finding includes:

Check name

Vulnerability status

Severity level

OWASP API category

📊 Risk Scoring

Normalized Risk Score: 0–100

Risk Levels: LOW / MEDIUM / HIGH / CRITICAL

Severity weights:

HIGH → 30

MEDIUM → 15

LOW → 5

The final score is normalized based on total checks executed.

🔁 CI/CD Integration

This project includes a GitHub Actions workflow that:

Builds the project on every push and pull request

Runs the API security scanner automatically

Uploads scan reports as build artifacts

Fails the pipeline if HIGH severity vulnerabilities are detected

⚠️ A failed CI run indicates security issues, not a build error.

🔐 Security Philosophy

Passive and non-intrusive testing

No active exploitation

Safe for CI/CD pipelines

Designed for early vulnerability detection

Clear alignment with OWASP API Security standards

📌 Disclaimer

This tool is intended for educational and defensive security purposes only.
Always ensure you have explicit permission before scanning any API.

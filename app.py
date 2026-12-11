
import streamlit as st
import pandas as pd
import sqlite3
import requests
import ssl
import socket
import re
import ipaddress
from urllib.parse import urlparse
from datetime import datetime, date
from contextlib import contextmanager

# =====================================================
# APPLICATION CONFIGURATION
# =====================================================

st.set_page_config(
    page_title="Oman CyberGuard",
    page_icon="🛡️",
    layout="wide"
)

APP_NAME = "Oman CyberGuard"
DB_NAME = "oman_cyberguard.db"
TIMEOUT = 8

# =====================================================
# DATABASE
# =====================================================

@contextmanager
def database():

    conn = sqlite3.connect(
        DB_NAME,
        check_same_thread=False
    )

    conn.row_factory = sqlite3.Row

    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def initialize_database():

    with database() as conn:

        conn.executescript("""

        CREATE TABLE IF NOT EXISTS incidents (

            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            category TEXT,
            severity TEXT,
            description TEXT,
            reporter TEXT,
            status TEXT DEFAULT 'Open',
            created_at TEXT,
            resolution TEXT

        );

        CREATE TABLE IF NOT EXISTS websites (

            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            url TEXT UNIQUE,
            last_score INTEGER,
            last_status TEXT,
            last_checked TEXT

        );

        CREATE TABLE IF NOT EXISTS website_history (

            id INTEGER PRIMARY KEY AUTOINCREMENT,
            website_id INTEGER,
            score INTEGER,
            status TEXT,
            findings TEXT,
            checked_at TEXT

        );

        CREATE TABLE IF NOT EXISTS quiz_results (

            id INTEGER PRIMARY KEY AUTOINCREMENT,
            participant TEXT,
            score INTEGER,
            total INTEGER,
            percentage REAL,
            completed_at TEXT

        );

        """)


initialize_database()


def execute(sql, params=()):

    with database() as conn:
        cursor = conn.execute(sql, params)
        return cursor.lastrowid


def read_data(sql, params=()):

    with database() as conn:
        return pd.read_sql_query(
            sql,
            conn,
            params=params
        )


def current_time():

    return datetime.now().isoformat(timespec="seconds")


# =====================================================
# SECURITY: SAFE PUBLIC URL VALIDATION
# =====================================================

def validate_url(url):

    url = url.strip()

    if not url:
        raise ValueError("Please enter a website URL.")

    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme not in ["http", "https"]:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ValueError("Invalid hostname.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not accepted.")

    if parsed.port not in [None, 80, 443]:
        raise ValueError("Only standard web ports are supported.")

    host = parsed.hostname.lower()

    if host == "localhost" or host.endswith(
        (".localhost", ".local")
    ):
        raise ValueError("Local network targets are not allowed.")

    try:

        ip = ipaddress.ip_address(host)

        if not ip.is_global:
            raise ValueError("Private or reserved IP addresses are not allowed.")

    except ValueError as exc:

        if "not allowed" in str(exc):
            raise

        try:

            addresses = socket.getaddrinfo(
                host,
                parsed.port or (
                    443 if parsed.scheme == "https" else 80
                ),
                type=socket.SOCK_STREAM
            )

            for item in addresses:

                address = ipaddress.ip_address(
                    item[4][0]
                )

                if not address.is_global:
                    raise ValueError(
                        "The hostname resolves to a private or reserved address."
                    )

        except socket.gaierror:
            raise ValueError("Hostname could not be resolved.")

    return url


def safe_website_request(url):

    clean_url = validate_url(url)

    response = requests.get(
        clean_url,
        timeout=TIMEOUT,
        allow_redirects=False,
        verify=True,
        stream=True,
        headers={
            "User-Agent": "OmanCyberGuard/1.0"
        }
    )

    return response


# =====================================================
# MODULE 1: PHISHING DETECTION
# =====================================================

def detect_phishing(text, mode):

    score = 0
    findings = []

    text = text.strip()

    if not text:

        return 0, ["No input provided."], "No assessment"

    if mode == "URL":

        try:
            url = validate_url(text)

        except ValueError as exc:

            return 40, [str(exc)], "Needs review"

        parsed = urlparse(url)

        if parsed.scheme != "https":

            score += 20
            findings.append(
                "Website does not use HTTPS."
            )

        if len(url) > 100:

            score += 10
            findings.append(
                "Unusually long URL."
            )

        if "@" in url:

            score += 20
            findings.append(
                "URL contains @ character."
            )

        if re.search(
            r"(login|verify|password|account|secure|billing)",
            url,
            re.I
        ):

            score += 15
            findings.append(
                "URL contains suspicious account-related keywords."
            )

        if re.search(
            r"(bit\.ly|tinyurl\.com|t\.co|cutt\.ly)",
            url,
            re.I
        ):

            score += 15
            findings.append(
                "URL uses a shortening service."
            )

        if not findings:

            findings.append(
                "No obvious suspicious URL indicators detected."
            )

    else:

        suspicious_words = [

            "verify your account",
            "account suspended",
            "urgent action required",
            "confirm your password",
            "click here immediately",
            "you have won",
            "claim your prize",
            "payment failed",
            "update your billing",
            "verify immediately"

        ]

        lowered = text.lower()

        for word in suspicious_words:

            if word in lowered:

                score += 15

                findings.append(
                    "Suspicious phrase detected: " + word
                )

        if re.search(
            r"\b(password|otp|bank details|card number)\b",
            lowered
        ):

            score += 20

            findings.append(
                "Message may request sensitive information."
            )

        if re.search(
            r"\b(urgent|immediately|final warning)\b",
            lowered
        ):

            score += 10

            findings.append(
                "Urgency or pressure language detected."
            )

        if re.search(r"https?://\S+", lowered):

            score += 10

            findings.append(
                "Message contains a clickable URL."
            )

        if not findings:

            findings.append(
                "No known phishing indicators detected."
            )

    score = min(score, 100)

    if score >= 60:
        risk = "HIGH RISK"

    elif score >= 30:
        risk = "MEDIUM RISK"

    else:
        risk = "LOW HEURISTIC RISK"

    return score, findings, risk


# =====================================================
# MODULE 2: WEBSITE SECURITY CHECKER
# =====================================================

def website_security_check(url):

    url = validate_url(url)

    parsed = urlparse(url)

    findings = []

    score = 100

    try:

        response = safe_website_request(url)

    except requests.exceptions.SSLError:

        return 0, [
            "TLS certificate validation failed."
        ], "TLS ERROR"

    except requests.exceptions.RequestException as exc:

        return 0, [
            "Connection failed: " + type(exc).__name__
        ], "CONNECTION ERROR"

    headers = {
        key.lower(): value
        for key, value in response.headers.items()
    }

    findings.append(
        f"HTTP response status: {response.status_code}"
    )

    if parsed.scheme != "https":

        score -= 25

        findings.append(
            "HTTPS is not enabled."
        )

    else:

        try:

            context = ssl.create_default_context()

            with socket.create_connection(
                (parsed.hostname, 443),
                timeout=TIMEOUT
            ) as sock:

                with context.wrap_socket(
                    sock,
                    server_hostname=parsed.hostname
                ) as secure:

                    findings.append(
                        "TLS version: " + str(secure.version())
                    )

        except Exception:

            score -= 25

            findings.append(
                "Could not validate TLS connection details."
            )

    security_headers = {

        "strict-transport-security":
            "HTTP Strict Transport Security",

        "content-security-policy":
            "Content Security Policy",

        "x-content-type-options":
            "X-Content-Type-Options",

        "x-frame-options":
            "X-Frame-Options",

        "referrer-policy":
            "Referrer Policy",

        "permissions-policy":
            "Permissions Policy"

    }

    for header, description in security_headers.items():

        if header in headers:

            findings.append(
                description + ": Present"
            )

        else:

            findings.append(
                description + ": Missing"
            )

            score -= 10

    if "server" in headers:

        findings.append(
            "Server technology information is exposed."
        )

        score -= 3

    if "x-powered-by" in headers:

        findings.append(
            "X-Powered-By header is exposed."
        )

        score -= 3

    score = max(0, min(score, 100))

    if score >= 80:

        status = "GOOD BASELINE"

    elif score >= 50:

        status = "NEEDS IMPROVEMENT"

    else:

        status = "HIGH PRIORITY REVIEW"

    return score, findings, status


# =====================================================
# SIDEBAR
# =====================================================

st.sidebar.title("🛡️ Oman CyberGuard")

st.sidebar.caption(
    "Cybersecurity Management Platform"
)

menu = st.sidebar.radio(

    "MAIN MENU",

    [

        "Dashboard",

        "Phishing Detection",

        "Website Security Checker",

        "Security Monitoring",

        "Awareness Training",

        "Incident Management",

        "Settings"

    ]

)

st.sidebar.divider()

st.sidebar.info(
    "Defensive cybersecurity application"
)


# =====================================================
# DASHBOARD
# =====================================================

if menu == "Dashboard":

    st.title("🛡️ Oman CyberGuard")

    st.subheader(
        "Cybersecurity Protection for Small Businesses"
    )

    incidents = read_data(
        "SELECT * FROM incidents"
    )

    websites = read_data(
        "SELECT * FROM websites"
    )

    quizzes = read_data(
        "SELECT * FROM quiz_results"
    )

    open_incidents = 0

    if not incidents.empty:

        open_incidents = incidents[
            incidents["status"].isin(
                ["Open", "Investigating"]
            )
        ].shape[0]

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Total Incidents",
        len(incidents)
    )

    col2.metric(
        "Open Incidents",
        open_incidents
    )

    col3.metric(
        "Monitored Websites",
        len(websites)
    )

    col4.metric(
        "Training Attempts",
        len(quizzes)
    )

    st.divider()

    left, right = st.columns(2)

    with left:

        st.subheader("Recent Incidents")

        if incidents.empty:

            st.info("No incidents reported.")

        else:

            st.dataframe(
                incidents[
                    [
                        "id",
                        "title",
                        "severity",
                        "status"
                    ]
                ].tail(10),

                use_container_width=True,
                hide_index=True
            )

    with right:

        st.subheader("Monitored Websites")

        if websites.empty:

            st.info("No websites registered.")

        else:

            st.dataframe(
                websites[
                    [
                        "name",
                        "url",
                        "last_score",
                        "last_status"
                    ]
                ],

                use_container_width=True,
                hide_index=True
            )


# =====================================================
# PHISHING DETECTION
# =====================================================

elif menu == "Phishing Detection":

    st.title("🎣 Phishing Detection")

    st.warning(
        "Do not open suspicious links or share passwords, OTPs or payment details."
    )

    mode = st.radio(
        "Select analysis type",
        ["URL", "Email / Message"],
        horizontal=True
    )

    text = st.text_area(
        "Enter suspicious URL or email content",
        height=160
    )

    if st.button(
        "Analyze",
        type="primary"
    ):

        score, findings, risk = detect_phishing(
            text,
            mode
        )

        st.metric(
            "Risk Score",
            f"{score}/100",
            risk
        )

        st.progress(score)

        st.subheader("Analysis Results")

        for finding in findings:

            st.write("• " + finding)

        if score >= 60:

            st.error(
                "High risk: Treat this content as suspicious."
            )

        elif score >= 30:

            st.warning(
                "Medium risk: Verify independently."
            )

        else:

            st.success(
                "No strong warning detected by the heuristic rules."
            )

    st.info(
        "This is a rule-based screening tool, not a guaranteed phishing verdict."
    )


# =====================================================
# WEBSITE SECURITY CHECKER
# =====================================================

elif menu == "Website Security Checker":

    st.title("🌐 Website Security Checker")

    st.write(
        "Check basic security configuration of a public website."
    )

    st.warning(
        "Only assess websites that you own or are authorized to test."
    )

    url = st.text_input(
        "Enter Website URL",
        placeholder="https://example.com"
    )

    if st.button(
        "Check Website",
        type="primary"
    ):

        try:

            score, findings, status = website_security_check(
                url
            )

            st.metric(
                "Security Baseline Score",
                f"{score}/100",
                status
            )

            st.progress(score)

            st.subheader("Security Findings")

            for finding in findings:

                st.write("• " + finding)

        except ValueError as exc:

            st.error(str(exc))

        except Exception as exc:

            st.error(
                "Security check failed: " +
                type(exc).__name__
            )


# =====================================================
# SECURITY MONITORING
# =====================================================

elif menu == "Security Monitoring":

    st.title("📡 Small-Business Security Monitoring")

    st.write(
        "Register public websites and run manual security checks."
    )

    with st.form("website_form"):

        name = st.text_input(
            "Business / Asset Name"
        )

        url = st.text_input(
            "Website URL"
        )

        add = st.form_submit_button(
            "Add Website"
        )

        if add:

            try:

                clean_url = validate_url(url)

                if not name.strip():

                    st.error(
                        "Enter a business or asset name."
                    )

                else:

                    execute(
                        """
                        INSERT INTO websites
                        (name,url)
                        VALUES (?,?)
                        """,

                        (
                            name.strip(),
                            clean_url
                        )
                    )

                    st.success(
                        "Website registered successfully."
                    )

                    st.rerun()

            except sqlite3.IntegrityError:

                st.error(
                    "Website already registered."
                )

            except ValueError as exc:

                st.error(str(exc))

    websites = read_data(
        "SELECT * FROM websites ORDER BY id DESC"
    )

    st.subheader("Registered Websites")

    if websites.empty:

        st.info("No websites registered.")

    else:

        st.dataframe(
            websites,
            use_container_width=True,
            hide_index=True
        )

        website_ids = websites["id"].tolist()

        selected = st.selectbox(
            "Select website",
            website_ids
        )

        if st.button(
            "Run Security Monitoring",
            type="primary"
        ):

            website = websites[
                websites["id"] == selected
            ].iloc[0]

            try:

                score, findings, status = website_security_check(
                    website["url"]
                )

            except Exception as exc:

                score = 0

                status = "CHECK FAILED"

                findings = [
                    type(exc).__name__
                ]

            execute(

                """
                INSERT INTO website_history
                (website_id,score,status,findings,checked_at)
                VALUES (?,?,?,?,?)
                """,

                (
                    int(selected),
                    score,
                    status,
                    "\n".join(findings),
                    current_time()
                )

            )

            execute(

                """
                UPDATE websites
                SET last_score=?,
                    last_status=?,
                    last_checked=?
                WHERE id=?
                """,

                (
                    score,
                    status,
                    current_time(),
                    int(selected)
                )

            )

            st.metric(
                "Latest Security Score",
                f"{score}/100",
                status
            )

            for finding in findings:

                st.write("• " + finding)

            st.rerun()

        history = read_data(

            """
            SELECT checked_at,score,status,findings
            FROM website_history
            WHERE website_id=?
            ORDER BY id DESC
            LIMIT 20
            """,

            (int(selected),)

        )

        st.subheader("Monitoring History")

        st.dataframe(
            history,
            use_container_width=True,
            hide_index=True
        )


# =====================================================
# AWARENESS TRAINING
# =====================================================

elif menu == "Awareness Training":

    st.title("🎓 Cybersecurity Awareness Training")

    st.write(
        "Test your knowledge of basic cybersecurity practices."
    )

    questions = [

        {
            "question":
                "You receive an unexpected email asking for your password. What should you do?",

            "options": [
                "Click the link",
                "Send your password",
                "Verify through an official channel",
                "Ignore all security warnings"
            ],

            "answer": 2
        },

        {
            "question":
                "Which password is stronger?",

            "options": [
                "12345678",
                "password",
                "A long unique passphrase",
                "Your name"
            ],

            "answer": 2
        },

        {
            "question":
                "What should you do before opening an unexpected attachment?",

            "options": [
                "Open immediately",
                "Verify the sender",
                "Disable antivirus",
                "Forward to everyone"
            ],

            "answer": 1
        },

        {
            "question":
                "Why is multi-factor authentication important?",

            "options": [
                "It adds another verification step",
                "It removes passwords",
                "It blocks every cyberattack",
                "It disables security software"
            ],

            "answer": 0
        },

        {
            "question":
                "What should an employee do after noticing an unknown account login?",

            "options": [
                "Ignore it",
                "Delete all logs",
                "Report it immediately",
                "Share it publicly"
            ],

            "answer": 2
        }

    ]

    with st.form("training_quiz"):

        participant = st.text_input(
            "Participant Name (Optional)"
        )

        answers = []

        for i, question in enumerate(questions):

            st.markdown(
                f"**Q{i+1}. {question['question']}**"
            )

            answer = st.radio(

                "Select answer",

                question["options"],

                key=f"question_{i}",

                index=None

            )

            answers.append(answer)

        submitted = st.form_submit_button(
            "Submit Quiz",
            type="primary"
        )

    if submitted:

        if any(answer is None for answer in answers):

            st.error(
                "Please answer all questions."
            )

        else:

            score = 0

            for i, answer in enumerate(answers):

                correct = questions[i]["options"][
                    questions[i]["answer"]
                ]

                if answer == correct:

                    score += 1

            percentage = (
                score / len(questions)
            ) * 100

            execute(

                """
                INSERT INTO quiz_results
                (participant,score,total,percentage,completed_at)
                VALUES (?,?,?,?,?)
                """,

                (
                    participant.strip(),
                    score,
                    len(questions),
                    percentage,
                    current_time()
                )

            )

            st.success(
                f"Your score: {score}/{len(questions)} ({percentage:.0f}%)"
            )

            for i, question in enumerate(questions):

                st.write(
                    f"Q{i+1}: Correct answer: "
                    f"{question['options'][question['answer']]}"
                )

    results = read_data(
        "SELECT * FROM quiz_results ORDER BY id DESC LIMIT 20"
    )

    st.subheader("Training Results")

    st.dataframe(
        results,
        use_container_width=True,
        hide_index=True
    )


# =====================================================
# INCIDENT MANAGEMENT
# =====================================================

elif menu == "Incident Management":

    st.title("🚨 Incident Reporting and Management")

    st.write(
        "Report and manage cybersecurity incidents."
    )

    with st.form("incident_form"):

        title = st.text_input(
            "Incident Title"
        )

        category = st.selectbox(

            "Incident Category",

            [

                "Phishing",

                "Malware",

                "Unauthorized Access",

                "Data Exposure",

                "Website Compromise",

                "Lost Device",

                "Suspicious Activity",

                "Other"

            ]

        )

        severity = st.selectbox(

            "Severity",

            [
                "Low",
                "Medium",
                "High",
                "Critical"
            ]

        )

        reporter = st.text_input(
            "Reporter Name"
        )

        description = st.text_area(
            "Incident Description",
            height=130
        )

        submitted = st.form_submit_button(
            "Submit Incident",
            type="primary"
        )

        if submitted:

            if not title.strip() or not description.strip():

                st.error(
                    "Title and description are required."
                )

            else:

                execute(

                    """
                    INSERT INTO incidents
                    (
                        title,
                        category,
                        severity,
                        description,
                        reporter,
                        status,
                        created_at
                    )
                    VALUES (?,?,?,?,?,?,?)
                    """,

                    (

                        title.strip(),

                        category,

                        severity,

                        description.strip(),

                        reporter.strip(),

                        "Open",

                        current_time()

                    )

                )

                st.success(
                    "Incident reported successfully."
                )

                st.rerun()

    st.divider()

    st.subheader("Incident Register")

    incidents = read_data(
        "SELECT * FROM incidents ORDER BY id DESC"
    )

    if incidents.empty:

        st.info(
            "No incidents have been reported."
        )

    else:

        st.dataframe(
            incidents,
            use_container_width=True,
            hide_index=True
        )

        selected_id = st.selectbox(
            "Select Incident ID",
            incidents["id"].tolist()
        )

        selected_incident = incidents[
            incidents["id"] == selected_id
        ].iloc[0]

        st.write(
            "**Description:**",
            selected_incident["description"]
        )

        with st.form("update_incident"):

            status = st.selectbox(

                "Update Status",

                [
                    "Open",
                    "Investigating",
                    "Contained",
                    "Resolved",
                    "Closed"
                ]

            )

            resolution = st.text_area(
                "Investigation Notes / Resolution",
                value=selected_incident["resolution"] or ""
            )

            update = st.form_submit_button(
                "Update Incident"
            )

            if update:

                execute(

                    """
                    UPDATE incidents
                    SET status=?,
                        resolution=?
                    WHERE id=?
                    """,

                    (
                        status,
                        resolution.strip(),
                        int(selected_id)
                    )

                )

                st.success(
                    "Incident updated."
                )

                st.rerun()


# =====================================================
# SETTINGS
# =====================================================

elif menu == "Settings":

    st.title("⚙️ Settings and Security Guidance")

    st.subheader("Application Information")

    st.write(
        "Oman CyberGuard is a defensive cybersecurity MVP "
        "designed for small businesses."
    )

    st.subheader("Current Features")

    st.markdown("""

    - Phishing URL and message screening
    - Website HTTPS and TLS checks
    - Security HTTP header checks
    - Website monitoring history
    - Cybersecurity awareness quizzes
    - Incident reporting and tracking
    - SQLite database

    """)

    st.subheader("Future Enhancements")

    st.markdown("""

    - AI-powered phishing classification
    - Arabic and English AI assistant
    - Email security integration
    - Automated scheduled monitoring
    - Email and WhatsApp alerts
    - User registration and authentication
    - PostgreSQL database
    - Organization-level dashboards
    - Advanced incident response
    - SIEM integration

    """)

    st.warning(
        "This is an MVP, not a complete enterprise security product. "
        "Website checks are limited and phishing detection is heuristic."
    )

    st.info(
        "Only assess websites and systems that you own or are authorized to test."
    )


# =====================================================
# FOOTER
# =====================================================

st.sidebar.divider()

st.sidebar.caption(
    "Oman CyberGuard | Cybersecurity MVP"
)

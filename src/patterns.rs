use regex::Regex;
use std::borrow::Cow;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Clone)]
pub struct SecretPattern {
    pub rule_id: &'static str,
    pub name: Cow<'static, str>,
    pub description: Cow<'static, str>,
    pub severity: Severity,
    pub regex: Regex,
}

fn pat(
    rule_id: &'static str,
    name: &'static str,
    description: &'static str,
    severity: Severity,
    pattern: &str,
) -> SecretPattern {
    SecretPattern {
        rule_id,
        name: Cow::Borrowed(name),
        description: Cow::Borrowed(description),
        severity,
        regex: Regex::new(pattern).unwrap(),
    }
}

pub fn get_high_confidence_patterns() -> Vec<SecretPattern> {
    vec![
        // AWS Access Key ID
        pat(
            "SG001",
            "AWS Access Key",
            "Amazon Web Services Access Key ID",
            Severity::Critical,
            r"\b(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b",
        ),
        // OpenAI API Key (Legacy & Project format)
        pat(
            "SG002",
            "OpenAI API Key",
            "OpenAI Platform/Project Secret Token",
            Severity::Critical,
            r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b",
        ),
        // Anthropic Claude API Key
        pat(
            "SG003",
            "Anthropic API Key",
            "Anthropic Claude API Secret Key",
            Severity::Critical,
            r"\bsk-ant-api03-[A-Za-z0-9_-]{80,}\b",
        ),
        // GitHub Personal Access Token (Classic & Fine-Grained)
        pat(
            "SG004",
            "GitHub Token",
            "GitHub Personal Access or OAuth Token",
            Severity::Critical,
            r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b",
        ),
        // Slack Tokens (Bot, User, Workspace)
        pat(
            "SG005",
            "Slack Token",
            "Slack Bot/User Authentication Token",
            Severity::High,
            r"\bxox[baprs]-[0-9A-Za-z_-]{10,}\b",
        ),
        // Slack Incoming Webhook
        pat(
            "SG006",
            "Slack Webhook",
            "Slack Incoming Webhook URL",
            Severity::High,
            r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8,12}/[a-zA-Z0-9_]{24}",
        ),
        // Stripe API Keys (Live & Test Secret Keys)
        pat(
            "SG007",
            "Stripe Secret Key",
            "Stripe Payment Gateway Secret API Key",
            Severity::Critical,
            r"\b(?:sk|rk)_(?:test|live)_[0-9a-zA-Z]{24,}\b",
        ),
        // Google Cloud / Gemini API Key
        pat(
            "SG008",
            "Google API Key",
            "Google Cloud / Gemini API Key",
            Severity::High,
            r"\bAIza[0-9A-Za-z-_]{35}\b",
        ),
        // Hugging Face Access Token
        pat(
            "SG009",
            "HuggingFace Token",
            "Hugging Face User Access Token",
            Severity::High,
            r"\bhf_[a-zA-Z0-9]{34,}\b",
        ),
        // Supabase / JWT service role tokens
        pat(
            "SG010",
            "JWT / Supabase Token",
            "JSON Web Token / Supabase Service Role Key",
            Severity::High,
            r"\beyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b",
        ),
        // Private Key Blocks
        pat(
            "SG011",
            "Private Key Block",
            "PEM/OpenSSH/RSA/PGP Private Key Header",
            Severity::Critical,
            r"-----BEGIN (?:(?:RSA|OPENSSH|EC|DSA|PGP|ENCRYPTED) )?PRIVATE KEY-----",
        ),
        // Database Connection Strings with Passwords
        pat(
            "SG012",
            "Database Connection URI",
            "Database Connection String containing plaintext password",
            Severity::Critical,
            r"(?i)\b(postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis|amqps?):\/\/[a-zA-Z0-9_.-]+:\S{3,}@[a-zA-Z0-9_.-]+",
        ),
        // SendGrid API Key
        pat(
            "SG013",
            "SendGrid API Key",
            "SendGrid Email API Token",
            Severity::High,
            r"\bSG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}\b",
        ),
        // Postman API Key
        pat(
            "SG014",
            "Postman API Key",
            "Postman Workspace API Token",
            Severity::High,
            r"\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b",
        ),
        // NPM Access Token
        pat(
            "SG015",
            "NPM Access Token",
            "Node Package Manager Automation/Publishing Token",
            Severity::Critical,
            r"\bnpm_[A-Za-z0-9]{36}\b",
        ),
        // Twilio API Key
        pat(
            "SG016",
            "Twilio API Key",
            "Twilio Telephony & SMS API Key",
            Severity::High,
            r"\bSK[0-9a-fA-F]{32}\b",
        ),
        // Resend API Key
        pat(
            "SG017",
            "Resend API Key",
            "Resend Email Service API Token",
            Severity::High,
            r"\bre_[a-zA-Z0-9]{32,}\b",
        ),
        // Sentry Auth Token
        pat(
            "SG018",
            "Sentry Auth Token",
            "Sentry Error Monitoring Authentication Token",
            Severity::High,
            r"\bsntrys_[a-zA-Z0-9]{64}\b",
        ),
        // Shopify Access Token
        pat(
            "SG019",
            "Shopify Token",
            "Shopify Admin/Storefront Access Token",
            Severity::High,
            r"\bshpat_[a-fA-F0-9]{32}\b",
        ),
        // Square Access Token
        pat(
            "SG020",
            "Square Access Token",
            "Square Payments Merchant Access Token",
            Severity::High,
            r"\bsq0atp-[0-9A-Za-z\-_]{22}\b",
        ),
        // PyPI API Token
        pat(
            "SG021",
            "PyPI Token",
            "Python Package Index Upload API Token",
            Severity::Critical,
            r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,}\b",
        ),
        // Discord Bot Token
        pat(
            "SG022",
            "Discord Bot Token",
            "Discord Application Bot Token",
            Severity::High,
            r"\b[MN][A-Za-z0-9]{23,25}\.[A-Za-z0-9-_]{6}\.[A-Za-z0-9-_]{27,38}\b",
        ),
        // Grafana Service Account Token
        pat(
            "SG023",
            "Grafana Token",
            "Grafana Cloud / Service Account Token",
            Severity::High,
            r"\bglsa_[A-Za-z0-9]{32}_[A-Za-z0-9]{8}\b",
        ),
        // Linear API Key
        pat(
            "SG024",
            "Linear API Key",
            "Linear Project Management Personal API Key",
            Severity::High,
            r"\blin_api_[a-zA-Z0-9]{40}\b",
        ),
        // MySQL/MariaDB CLI Inline Password
        pat(
            "SG025",
            "MySQL CLI Inline Password",
            "MySQL/MariaDB CLI -p inline password",
            Severity::High,
            r#"\b(?i:mysql|mysqldump|mariadb)\b[^\r\n]*?\s-p(?:"(?:\\.|[^"\\\r\n]){4,}"|'(?:[^'\r\n]|'\\''){4,}'|(?:\\[^\r\n]|[^\s"';|&\\]){4,})"#,
        ),
        // Sensitive Password Environment Assignment
        pat(
            "SG026",
            "Database Password Assignment",
            "Hardcoded database/admin password assignment",
            Severity::High,
            r#"(?i)\b(?:DB_PASSWORD|DATABASE_PASSWORD|POSTGRES_PASSWORD|PGPASSWORD|MYSQL_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PWD|REDIS_PASSWORD|ADMIN_PASSWORD)\s*=\s*(?:"(?:\\.|[^"\\\r\n]){6,}"|'(?:[^'\r\n]|'\\''){6,}'|(?:\\[^\r\n]|[^\s'"\\]){6,})"#,
        ),
        // MySQL/MariaDB CLI --password= Flag
        pat(
            "SG027",
            "MySQL CLI Password Flag",
            "MySQL/MariaDB CLI --password= credential",
            Severity::High,
            r#"\b(?i:mysql|mysqldump|mariadb)\b[^\r\n]*?\s--password=(?:"(?:\\.|[^"\\\r\n]){4,}"|'(?:[^'\r\n]|'\\''){4,}'|(?:\\[^\r\n]|[^\s"';|&\\]){4,})"#,
        ),
        // curl -u / --user Inline Credential
        pat(
            "SG028",
            "cURL Basic Auth Credential",
            "cURL -u/--user inline username:password",
            Severity::High,
            r#"\bcurl\b[^\r\n]*?\s(?:-u|--user)(?:=|\s+)(?:"[^":\r\n]+:(?:\\.|[^"\\\r\n]){4,}"|'[^':\r\n]+:(?:[^'\r\n]|'\\''){4,}'|[^\s:'"\\]+:(?:\\[^\r\n]|[^\s"';|&\\]){4,})"#,
        ),
        // sshpass -p / docker login -p / --password
        pat(
            "SG029",
            "CLI Password Flag",
            "sshpass or docker login inline password",
            Severity::High,
            r#"(?:\bsshpass\b[^\r\n]*?\s-p(?:\s+)?|\bdocker\s+login\b[^\r\n]*?\s(?:-p(?:=|\s+)?|--password(?:=|\s+)))(?:"(?:\\.|[^"\\\r\n]){4,}"|'(?:[^'\r\n]|'\\''){4,}'|(?:\\[^\r\n]|[^\s"';|&\\]){4,})"#,
        ),
        // HTTP Authorization: Bearer Token
        pat(
            "SG030",
            "HTTP Bearer Token",
            "HTTP Authorization Bearer credential",
            Severity::High,
            r#"(?i)\bAuthorization:\s*Bearer\s+(?:\\[^\r\n]|[^\s"';|&\\]){8,}"#,
        ),
    ]
}

from dataclasses import dataclass
import re

@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    description: str
    remediation: str
    pattern: re.Pattern
    extensions: tuple[str, ...] = ()

RULES = [
    Rule("NDT29THDEC.SECRET.PRIVATE_KEY", "Private key material", "critical",
         "A PEM private-key marker appears in a file.",
         "Remove the key, rotate it, and store it in a secret manager.",
         re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", re.I)),
    Rule("NDT29THDEC.SECRET.GENERIC", "Possible hard-coded secret", "high",
         "A secret-like variable is assigned a non-placeholder string.",
         "Move credentials to a secret manager or environment variable; rotate exposed credentials.",
         re.compile(r"""(?ix)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret)\b\s*[:=]\s*["'](?!["']|your_|changeme|example|placeholder|<|\$)[^"'\s]{6,}["']""")),
    Rule("NDT29THDEC.PY.EVAL", "Dynamic eval", "high",
         "Python eval() evaluates dynamically supplied expressions.",
         "Avoid eval; use explicit parsing or constrained data formats.",
         re.compile(r"\beval\s*\("), (".py",)),
    Rule("NDT29THDEC.PY.EXEC", "Dynamic exec", "high",
         "Python exec() executes dynamically supplied code.",
         "Avoid exec; use explicit dispatch or a safe interpreter.",
         re.compile(r"\bexec\s*\("), (".py",)),
    Rule("NDT29THDEC.PY.PICKLE", "Unsafe pickle deserialization", "high",
         "pickle.load/loads can execute code when loading untrusted data.",
         "Do not unpickle untrusted input; prefer JSON or a non-executable format.",
         re.compile(r"\bpickle\s*\.\s*(?:load|loads)\s*\("), (".py",)),
    Rule("NDT29THDEC.PY.SUBPROCESS_SHELL", "Shell execution enabled", "high",
         "A subprocess call appears to enable shell=True on the same line.",
         "Pass an argument list with shell=False and validate arguments.",
         re.compile(r"\bsubprocess\s*\.\s*\w+\s*\(.*\bshell\s*=\s*True"), (".py",)),
    Rule("NDT29THDEC.JS.EVAL", "JavaScript eval", "high",
         "eval() dynamically executes JavaScript.",
         "Avoid eval; use explicit parsing and safe dispatch.",
         re.compile(r"\beval\s*\("), (".js", ".jsx", ".ts", ".tsx")),
    Rule("NDT29THDEC.JS.INNERHTML", "Potentially unsafe innerHTML", "medium",
         "innerHTML assignment can create DOM XSS if the value is untrusted.",
         "Prefer textContent or sanitize with a context-aware sanitizer.",
         re.compile(r"\.innerHTML\s*="), (".js", ".jsx", ".ts", ".tsx")),
    Rule("NDT29THDEC.SQL.STRING_BUILD", "Potential SQL string construction", "medium",
         "SQL-like text appears near concatenation or interpolation indicators.",
         "Use parameterized queries and bind values separately.",
         re.compile(r"""(?is)(?:SELECT|UPDATE|INSERT\s+INTO|DELETE\s+FROM)[^;\n]{0,180}(?:\+\s*[A-Za-z_$]|\$\{|%\s*[sd])"""),
         (".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".java", ".cs", ".go", ".rb")),
    Rule("NDT29THDEC.TLS.VERIFY_DISABLED", "TLS verification disabled", "high",
         "A common API disables certificate or hostname verification.",
         "Enable certificate validation and use a trusted CA bundle.",
         re.compile(r"(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*0)")),
    Rule("NDT29THDEC.CORS.PERMISSIVE", "Wildcard CORS origin", "medium",
         "A wildcard CORS origin setting appears.",
         "Allow only trusted origins; avoid wildcard origins for credentialed requests.",
         re.compile(r"""(?i)(?:Access-Control-Allow-Origin|allow_origins?)["']?\s*[:=]\s*["']\*["']""")),
    Rule("NDT29THDEC.CONFIG.DEBUG_ENABLED", "Debug mode enabled", "low",
         "A common configuration key explicitly enables debug mode.",
         "Disable debug mode in production and avoid exposing stack traces.",
         re.compile(r"""(?i)\b(?:DEBUG|debug)\s*[:=]\s*(?:true|True|1)\b"""),
         (".env", ".ini", ".yaml", ".yml", ".toml", ".json", ".py", ".php")),
]

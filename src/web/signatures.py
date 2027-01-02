"""Signature engine: named, explainable detection rules mapped to OWASP / MITRE ATT&CK.

Rules run on the fully-decoded form of each request surface (see normalize.py), so
encoding tricks do not bypass them. Each hit carries a weight (0-10); hits combine as a
noisy-OR so several weak indicators add up but one weak hit never reaches CRITICAL.

This layer is deliberately *conservative*: it favours precision. The ML model covers
what regexes miss (novel / obfuscated payloads), and the two are fused in detector.py.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from src.web.http_event import SENSITIVE_PARAM, HttpEvent
from src.web.normalize import Normalized, normalize

I = re.I


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str            # SQL Injection | XSS | Path Traversal | Command Injection | ...
    weight: float            # 0-10
    pattern: re.Pattern[str]
    where: tuple[str, ...] = ("path", "query", "body", "header")
    owasp: str = ""
    mitre: str = ""


@dataclass
class Hit:
    rule_id: str
    name: str
    category: str
    weight: float
    location: str
    param: str
    evidence: str
    owasp: str
    mitre: str

    def as_dict(self) -> dict:
        return self.__dict__.copy()


def _r(pat: str, flags: int = I) -> re.Pattern[str]:
    return re.compile(pat, flags)


RULES_VERSION = "3.3.0"

_SQLI = "SQL Injection"
_NOSQL = "NoSQL Injection"
_XSS = "Cross-Site Scripting"
_PATH = "Path Traversal"
_CMD = "Command Injection"
_RECON = "Recon / Scanner"
_A03 = "A03:2021 Injection"
_A01 = "A01:2021 Broken Access Control"
_A05 = "A05:2021 Security Misconfiguration"
_A06 = "A06:2021 Vulnerable Components"
_A07 = "A07:2021 Identification and Authentication Failures"
_A08 = "A08:2021 Software and Data Integrity Failures"
_A10 = "A10:2021 SSRF"

RULES: tuple[Rule, ...] = (
    # ---------------------------- SQL injection ----------------------------
    Rule("SQLI-001", "UNION SELECT query stitching", _SQLI, 9.5, _r(r"\bunion\b(?:\s+(?:all|distinct))?\s+select\b"), owasp=_A03, mitre="T1190"),
    Rule("SQLI-002", "Boolean tautology (OR/AND x=x)", _SQLI, 8.5,
         _r(r"(?:['\"`)]|\b)\s*(?:or|and|\|\||&&)\s*['\"`(]?\s*(\w+)['\"`)]?\s*(?:=|like|<>|!=)\s*['\"`(]?\s*\1\b|"
            r"['\"]\s*\)*\s*(?:or|and)\s*\(*\s*['\"]?\w{0,12}['\"]?\s*\)*\s*(?:=|<>|!=|like)\s*\(*\s*['\"]?\w|"
            r"['\")\d]\s*(?:or|and)\s+(?:true|false|null|\d+)\s*(?:--|#|\)|;|/\*|$)|"
            r"\b(?:or|and|having)\s+\d+\s*=\s*\d+\s*(?:--|#|\)|;|$)|"
            r"['\"]\s*(?:or|and)\s+['\"]{2}\s*[-&^*= ]['\"]|['\"]\s*(?:or|and)\s+['\"]{2}\s*['\"]{2}|"
            r"\bor\s+(?:1|0|\d+)\s*--|\bor\s+([a-z])\s*=\s*([a-z])\s*(?:--|#|$)|"
            r"['\"]\s*(?:and|or)\s+\S+\s+is\s+(?:not\s+)?null"), owasp=_A03, mitre="T1190"),
    Rule("SQLI-003", "Quote followed by SQL comment terminator", _SQLI, 7.0, _r(r"['\"`)]\s*(?:--(?:\s|$|\+)|#|/\*|;\s*--)"), owasp=_A03, mitre="T1190"),
    Rule("SQLI-004", "Stacked query with DDL/DML keyword", _SQLI, 9.0,
         _r(r";\s*(?:drop|insert|update|delete|create|alter|truncate|exec(?:ute)?|shutdown|declare|select|grant|merge)\b"), owasp=_A03, mitre="T1190"),
    Rule("SQLI-005", "Time-based blind SQLi function", _SQLI, 9.0,
         _r(r"\b(?:sleep|pg_sleep|benchmark)\s*\(\s*[\w_]+\s*[,)]|waitfor\s+delay\s+['\"]|dbms_pipe\.receive_message|dbms_lock\.sleep"), owasp=_A03, mitre="T1190"),
    Rule("SQLI-006", "Schema / metadata enumeration", _SQLI, 8.5,
         _r(r"\b(?:information_schema|sysobjects|syscolumns|pg_catalog|pg_tables|sqlite_master|all_tables|user_tables|mysql\.user|sys\.databases|msysobjects)\b"), owasp=_A03, mitre="T1190"),
    Rule("SQLI-007", "Dangerous DB function / file access", _SQLI, 9.0,
         _r(r"\b(?:xp_cmdshell|load_file|into\s+(?:out|dump)file|extractvalue|updatexml|utl_http|utl_inaddr|openrowset|sp_executesql|sp_oacreate|bulk\s+insert|copy\s+\w+\s+to\s+program)\b|\bdeclare\s+@\w+|;\s*begin\b|\bexec\s*\(?\s*@\w+"), owasp=_A03, mitre="T1190"),
    Rule("SQLI-008", "Error-based / enumeration helpers", _SQLI, 6.5,
         _r(r"\b(?:group_concat|concat_ws|char|chr|ascii|hex|unhex|version|database|schema|current_user|session_user)\s*\(\s*(?:\)|\d|@|\w+\s*\))|@@(?:version|hostname|datadir)|\border\s+by\s+\d{1,3}\b\s*(?:--|#|$)"), owasp=_A03, mitre="T1190"),
    Rule("SQLI-009", "SELECT ... FROM statement in input", _SQLI, 4.5, _r(r"\bselect\b[^;]{1,100}?\bfrom\b\s+[\w.`\"\[\]]+"), owasp=_A03, mitre="T1190"),
    Rule("SQLI-010", "Inline DML keywords (insert into / drop table / delete from)", _SQLI, 4.5,
         _r(r"\b(?:drop\s+(?:table|database|schema)|insert\s+into\s+\S+|delete\s+from\s+\S+|update\s+\S+\s+set\s+\S+\s*=|truncate\s+table)\b"), owasp=_A03, mitre="T1190"),
    Rule("SQLI-011", "NoSQL operator injection", _NOSQL, 8.5,
         _r(r"\[\s*\$(?:ne|gt|lt|gte|lte|regex|where|exists|in|nin|not|nor|or|and|mod|elemMatch|options|function|accumulator|expr|lookup|graphlookup|facet|eval|jsonschema|comment|hint)\s*\]|"
            r"^\$(?:ne|gt|lt|gte|lte|regex|where|exists|in|nin|not|nor|mod|function|eval)$|"
            r"\{\s*['\"]?\$(?:ne|gt|lt|gte|lte|where|regex|exists|in|nin|expr|function|eval|jsonschema)['\"]?\s*:|"
            r"\$(?:where|or|and|nor|comment)\s*:\s*['\"\[]|\bdb\.[a-z_]\w*\.(?:insert|find|update|remove|drop|delete(?:one|many))\s*\("),
         owasp=_A03, mitre="T1190"),
    Rule("SQLI-012", "OOB & DB-specific SQLi (SQLite/PG/MSSQL/Oracle/MySQL)", _SQLI, 8.5,
         _r(r"\b(?:xp_dirtree|xp_fileexist|xp_subdirs|utl_file|utl_tcp|utl_smtp|dbms_ldap|dbms_xmlgen|httpuritype|ctxsys\.drithsx\.sn|"
            r"pg_read_file|pg_ls_dir|lo_import|dblink|pg_sleep_for|pg_sleep_until|pg_stat_activity|pg_shadow|query_to_xml|"
            r"opendatasource|openquery|sp_configure|sp_addsrvrolemember|sys\.sql_logins|"
            r"load_extension|randomblob|zeroblob|sqlite_schema|v\$version|dba_users|gtid_subset|"
            r"floor\s*\(\s*rand\s*\(\s*0\s*\)\s*\*\s*2\s*\))\b|"
            r"\bcopy\s+\w+\s+from\s+(?:program|['\"]/)|\bwaitfor\s+time\s+['\"]"), owasp=_A03, mitre="T1190"),
    Rule("SQLI-013", "JSON-path SQLi operators", _SQLI, 7.0,
         _r(r"(?:->>|->)\s*['\"]\$[.\[]|\bjsonb?_(?:extract|unquote|extract_path)\s*\("), owasp=_A03, mitre="T1190"),
    Rule("NOSQL-002", "CouchDB / Elasticsearch / Neo4j / Redis injection", _NOSQL, 7.5,
         _r(r"/(?:_all_dbs|_all_docs|_find|_users|_config|_replicate|_security)(?:/|$|\?)|"
            r"\bctx\._source\b|\bapoc\.load\b|\b(?:flushall|slaveof|replicaof|module\s+load)\b"), owasp=_A03, mitre="T1190"),
    # ---------------------------- XSS ----------------------------
    Rule("XSS-001", "<script> element", _XSS, 9.0, _r(r"<\s*/?\s*script\b"), owasp=_A03, mitre="T1059.007"),
    Rule("XSS-002", "Inline event handler in tag", _XSS, 9.0,
         _r(r"<[^>]{0,200}?\bon[a-z]{3,20}\s*=|['\"\s/]on(?:error|load|click|mouse\w+|focus\w*|blur|toggle|start|begin|animation\w*|pointer\w+|key\w+|input|change|submit|reset|select|abort|unload|resize|scroll|wheel|drag\w*|drop|copy|cut|paste|play\w*|pause|ended|loadstart|loadeddata|loadedmetadata)\s*=\s*['\"]?[^&\s>]*"), owasp=_A03, mitre="T1059.007"),
    Rule("XSS-003", "javascript:/vbscript:/data: URI scheme", _XSS, 7.5,
         _r(r"(?:^|[\s\"'=(])(?:javascript|vbscript|livescript)\s*:|"
            r"data\s*:\s*(?:text/html|image/svg\+xml|application/xhtml\+xml|text/javascript|application/javascript|text/xml)|"
            r"data\s*:[^,;\r\n]{0,60};\s*base64\s*,\s*(?:ph[nmw]|pg[ikghl]|pd[89])"), owasp=_A03, mitre="T1059.007"),
    Rule("XSS-004", "Dangerous HTML element", _XSS, 7.0, _r(r"<\s*(?:iframe|object|embed|svg|math|img|video|audio|body|details|marquee|isindex|link|meta|style|base|form|input|button|textarea|frameset|applet|xml|template)\b[^>]*"), owasp=_A03, mitre="T1059.007"),
    Rule("XSS-005", "JS sink / DOM access", _XSS, 6.0, _r(r"\b(?:document\s*\.\s*(?:cookie|domain|location|write(?:ln)?)|window\s*\.\s*location|\.innerhtml|eval\s*\(|settimeout\s*\(|setinterval\s*\(|string\s*\.\s*fromcharcode|atob\s*\(|alert\s*[(`]|prompt\s*[(`]|confirm\s*\(|fetch\s*\(|xmlhttprequest)"), owasp=_A03, mitre="T1059.007"),
    Rule("XSS-006", "CSS expression / srcdoc / formaction vector", _XSS, 6.5, _r(r"expression\s*\(|\bsrcdoc\s*=|\bformaction\s*=|-moz-binding|behavior\s*:\s*url"), owasp=_A03, mitre="T1059.007"),
    # ---------------------------- Path traversal / LFI / RFI ----------------------------
    Rule("PATH-001", "Directory traversal sequence", _PATH, 8.0, _r(r"(?:^|[/\\;=\s\"'])\.\.(?:[/\\;]|$)|\.\.[/\\]{1,2}\.\.|(?:[/\\])\.\.\.?(?:[/\\;]|$)"), owasp=_A01, mitre="T1083"),
    Rule("PATH-002", "Sensitive OS file reference", _PATH, 9.0,
         _r(r"/etc/(?:passwd|shadow|group|hosts|issue|motd|sudoers|ssh|nginx|apache2|my\.cnf|crontab)|/proc/(?:self|\d+|version|cpuinfo)|/var/(?:log|www|lib/mysql)/|\b(?:boot\.ini|win\.ini|system32|sam|ntuser\.dat)\b|c:[/\\]+(?:windows|boot|inetpub|winnt)|(?:\.\./)+(?:\s*)(?:etc|windows|winnt|boot)"), owasp=_A01, mitre="T1083"),
    Rule("PATH-003", "PHP / protocol wrapper (LFI/RFI)", _PATH, 9.0, _r(r"\b(?:php|expect|zip|phar|data|glob|file|gopher|dict|jar|ogg|rar|zlib|compress\.\w+)://|php://(?:filter|input|fd|memory)"), owasp=_A03, mitre="T1190"),
    Rule("PATH-004", "Null-byte file extension bypass", _PATH, 7.5, _r(r"\x00\.?\w{0,6}"), owasp=_A01, mitre="T1190"),
    Rule("PATH-005", "Remote file inclusion (URL in include-style param)", _PATH, 7.0, _r(r"(?:^|=)\s*(?:https?|ftp)://[^\s&]+\.(?:php|txt|inc|asp|aspx|jsp|cgi|pl|sh)(?:\?|$|\s)"), where=("query", "body"), owasp=_A03, mitre="T1190"),
    Rule("PATH-006", "Absolute system path or server config file reference", _PATH, 7.0,
         _r(r"(?:^|[=\s\"'(;|])/(?:etc|proc|sys|root|boot|private/etc|var/(?:adm|log|run|spool|lib|mail|www)|usr/(?:local|lib|share|bin|sbin|etc)|dev/(?:null|zero|random|urandom|tcp|mem|sd\w)|bin|sbin)(?:/|$)|"
            r"(?:^|[=\s\"'(;|])[a-z]:[\\/]+(?:windows|winnt|boot|inetpub|program|php|apache|xampp|wamp|users)|\\\\(?:windows|winnt|php|apache|xampp|inetpub)\\|"
            r"\b(?:httpd|apache2?|nginx|my|mysql|php|proftpd|vsftpd|sshd?_config|smb|named|resolv)\.(?:conf|ini|cnf)\b|\bwp-config\b|\b(?:access|error)[_.]log\b|\.htpasswd\b"), owasp=_A01, mitre="T1083"),
    # ---------------------------- Command / code injection ----------------------------
    Rule("CMDI-001", "Shell metacharacter + command", _CMD, 9.0,
         _r(r"(?:;|\||&&|\|\||&|`|\$\(|%0a|\n|\r)\s*(?:/?(?:usr/)?(?:s?bin/)?)?(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|netcat|bash|sh|zsh|dash|python\d?|perl|php|ruby|node|powershell|pwsh|cmd(?:\.exe)?|ping|nslookup|dig|echo|chmod|chown|rm|mkdir|cp|mv|tftp|ftp|telnet|netstat|ifconfig|ipconfig|dir|type|net\s+(?:user|localgroup)|sleep|passwd|sudo|su|kill|xterm|nmap|base64(?!\s*,)|env|printenv|systeminfo|tasklist|reg\s+query|certutil|bitsadmin)\b"), owasp=_A03, mitre="T1059"),
    Rule("CMDI-002", "Shell interpreter / path reference", _CMD, 8.0, _r(r"/bin/(?:ba|z|da|k|c|tc)?sh\b|\bcmd(?:\.exe)?\s*/c\b|\bpowershell(?:\.exe)?\s+-(?:e|enc|c|nop|w)|/usr/bin/(?:python|perl|php|wget|curl|nc)\b"), owasp=_A03, mitre="T1059"),
    Rule("CMDI-003", "Shell variable / IFS evasion", _CMD, 7.0, _r(r"\$\{?ifs\}?|\$\{[a-z_]+:[-=+?]|\$'\\x[0-9a-f]{2}|\bbase64\s+-d\b|\|\s*(?:ba)?sh\b"), owasp=_A03, mitre="T1059"),
    Rule("CMDI-004", "Server-side code execution function (PHP/JSP/Py)", _CMD, 8.5,
         _r(r"<\?(?:php|=)|\b(?:eval|assert|system|passthru|shell_exec|popen|proc_open|pcntl_exec|exec)\s*\(\s*['\"$]|\bbase64_decode\s*\(|runtime\s*\.\s*getruntime\s*\(\s*\)\s*\.\s*exec|processbuilder|__import__\s*\(|os\s*\.\s*(?:system|popen)\s*\(|subprocess\s*\."), owasp=_A03, mitre="T1059"),
    # ---------------------------- Other injection classes ----------------------------
    Rule("LDAP-001", "LDAP filter injection", "LDAP Injection", 7.5,
         _r(r"[)(]\s*\(+\s*[|&!]\s*\(*\s*\w+\s*=|\)\s*\(\s*[|&!]\s*\(|\(\s*[|&!]\s*\(\s*\w+\s*=|\*\s*\)\s*\(\s*(?:\w+\s*=|\|)|\*\(\)\|[&!']|\(\s*(?:uid|cn|objectclass|mail|sn|samaccountname|userpassword)\s*=\s*\*"), owasp=_A03, mitre="T1190"),
    Rule("XPATH-001", "XPath injection", "XPath Injection", 7.5, _r(r"(?:/|\.\.)\s*/?\s*(?:child|parent|ancestor|descendant|following|preceding|self|attribute)\s*::|\b(?:count|name|string-length|substring|substring-before|substring-after|local-name|normalize-space)\s*\(\s*(?:/|\.\.|\w*\s*\(\s*/)|'\s*or\s*'[^']*'\s*=\s*'|\bposition\s*\(\s*\)\s*="), owasp=_A03, mitre="T1190"),
    Rule("SSI-001", "Server-side include directive", "SSI Injection", 9.0, _r(r"<!--\s*#\s*(?:exec|include|echo|config|fsize|flastmod|printenv|set)\b"), owasp=_A03, mitre="T1190"),
    Rule("XXE-001", "XML external entity / DOCTYPE", "XXE", 9.0, _r(r"<!\s*(?:doctype|entity)\b[^>]*\b(?:system|public)\b|<!entity\s+%?\s*\w+\s+(?:system|public)|<!\s*doctype\s+\w+\s*\[\s*<!entity|xmlns:xi\s*=|xi:include"), owasp="A05:2021 Security Misconfiguration", mitre="T1190"),
    Rule("SSTI-001", "Template-engine expression", "Template Injection", 8.0, _r(r"\{\{\s*[^}]{0,80}(?:\*|\+|\bconfig\b|\bself\b|\brequest\b|__\w+__|\bcycler\b|\blipsum\b)[^}]*\}\}|\{%\s*(?:import|include|set|for|if)\b[^%]*%\}|__class__|__mro__|__subclasses__|__globals__|\$smarty\.|\{php\}|<%[=!\s].{0,60}%>|\$\{\s*(?:\d+\s*[*+]\s*\d+|T\(|@java|class\.|new\s)|#\{\s*(?:\d+\s*[*+]|T\()"), owasp=_A03, mitre="T1190"),
    Rule("SSRF-001", "Request to internal / metadata address", "SSRF", 7.5,
         _r(r"(?:https?|gopher|dict|ftp|ldap|tftp|sftp|file)://(?:[^/\s@]*@)?(?:127\.\d+\.\d+\.\d+|localhost|0\.0\.0\.0|0x7f[0-9a-f]*|\[::1?\]|169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)"), where=("query", "body", "header"), owasp=_A10, mitre="T1190"),
    Rule("CRLF-001", "CRLF / HTTP response splitting", "Header Injection", 7.0, _r(r"[\r\n]+\s*(?:set-cookie|location|content-(?:type|length)|http/\d|x-[\w-]+)\s*:|\r\n\r\n"), where=("path", "query", "body"), owasp=_A03, mitre="T1190"),
    Rule("LOG4J-001", "Log4Shell JNDI lookup", "Log4Shell / JNDI", 10.0, _r(r"\$\{\s*(?:[^}]{0,40}:)?[^}]{0,30}j[^}]{0,12}n[^}]{0,12}d[^}]{0,12}i\s*:\s*(?:ldap|ldaps|rmi|dns|iiop|http|https|nis|corba)|\$\{\s*(?:jndi|lower|upper|env|sys|java|date|::-|base64)[:\-]"), owasp=_A06, mitre="T1190"),
    Rule("SHELLSHOCK-001", "Shellshock function definition", "Shellshock", 10.0, _r(r"\(\s*\)\s*\{[^}]*\}\s*;|\(\s*\)\s*\{\s*:\s*;\s*\}"), where=("header", "query"), owasp=_A06, mitre="T1190"),
    Rule("SPRING-001", "Spring4Shell / SpEL / class-loader parameter", "Remote Code Execution", 9.5, _r(r"class\.(?:module|classloader)\b|\bspring\.cloud\.function\.routing-expression\b|T\(java\.lang\.(?:runtime|processbuilder)"), owasp=_A06, mitre="T1190"),
    Rule("DESER-001", "Java/PHP/.NET/Python/Ruby serialized-object marker", "Deserialization", 7.5,
         _r(r"\brO0AB[A-Za-z0-9+/]{10,}|\bo:\d+:\"[\w\\]+\":\d+:\{|\bac ed 00 05\b|aced0005|__viewstate\b[^&]{0,200}[a-z0-9+/]{80,}|\bysoserial\b|\bgASV[A-Za-z0-9+/]{8,}|\bAAEAAAD/////|H4sI[A-Za-z0-9+/]{12,}"), owasp="A08:2021 Software and Data Integrity Failures", mitre="T1190"),
    # ---------------------------- Recon / probing ----------------------------
    Rule("RECON-001", "Known security-scanner user-agent", _RECON, 6.5,
         _r(r"\b(?:sqlmap|nikto|nmap(?:\s+scripting)?|masscan|acunetix|nessus|openvas|wpscan|dirbuster|dirb|gobuster|ffuf|wfuzz|feroxbuster|nuclei|zgrab|havij|arachni|w3af|zaproxy|owasp[\s_-]?zap|burp(?:suite)?|hydra|metasploit|commix|jaeles|xsstrike|paros|webinspect|appscan|netsparker|skipfish|whatweb|fimap|joomscan|droopescan|cmsmap|brutus|medusa|libwww-perl|pangolin|grabber|sqlninja|dotdotpwn|vega)\b"), where=("header",), owasp=_A05, mitre="T1595"),
    Rule("RECON-002", "Sensitive file / VCS / config probe", _RECON, 7.0,
         _r(r"/\.(?:git|svn|hg|bzr|env|aws|ssh|docker|npmrc|htpasswd|htaccess|ds_store|bash_history|idea|vscode|gitlab-ci\.yml|travis\.yml)(?:/|$|\.|\?)|/(?:wp-config\.php|config\.php|configuration\.php|settings\.py|web\.config|appsettings\.json|\.?database\.yml|docker-compose\.ya?ml|id_rsa|credentials|secrets?\.(?:json|ya?ml)|composer\.(?:json|lock)|package-lock\.json|backup\.(?:sql|zip|tar|tgz))(?:$|\?|~|\.bak)|\.(?:bak|old|orig|save|swp|sql|dump|tar\.gz|tgz|rar|7z|pem|key|p12|pfx|log)(?:$|\?|~)"), where=("path",), owasp=_A05, mitre="T1083"),
    Rule("RECON-003", "Admin panel / known-vulnerable endpoint probe", _RECON, 6.0,
         _r(r"/(?:phpmyadmin|pma|myadmin|adminer|phpinfo|info)\.php|/(?:phpmyadmin|pma|adminer|manager/html|jmx-console|web-console|invoker/jmxinvokerservlet|solr/admin|actuator/(?:env|heapdump|shutdown|gateway)|server-status|server-info|\.well-known/\.\./|cgi-bin/(?:\.\.|test-cgi|php|bash|admin)|boaform|hnap1|_ignition/execute-solution|vendor/phpunit/|containers/json|api/v1/pods|console/login|jenkins/script|script(?:/|$)|axis2/axis2-admin|struts2?-showcase|druid/index|ecp/|owa/auth|autodiscover/autodiscover\.json|remote/login|fgt_lang|vpn/\.\./|mgmt/tm/|rest/v1/[^/\s]{0,64}search|wls-wsat|_async/asyncresponseservice|cfide/administrator|fckeditor|ckfinder|elfinder)"), where=("path",), owasp=_A05, mitre="T1190"),
    Rule("RECON-004", "Web-shell / backdoor filename", "Web Shell", 8.5, _r(r"/(?:c99|r57|wso|b374k|alfa|china[-_]?chopper|webshell|backdoor|shell|cmd|up(?:load)?er?|eval-stdin|0wn|hack|xmlrpc_server|bypass)\w{0,6}\.(?:php\d?|asp|aspx|jsp|jspx|cgi|pl|py)\b"), where=("path",), owasp=_A03, mitre="T1505.003"),
)

_CVE = "Known CVE Exploit"
_EXTRA: tuple[Rule, ...] = (
    # ---- SSRF family (extends SSRF-001) ----
    Rule("SSRF-002", "Obfuscated internal IP (decimal/hex/octal) in URL", "SSRF", 7.0,
         _r(r"(?:https?|gopher|dict|ftp)://(?:[^/\s@]*@)?(?:\d{8,10}|0x[0-9a-f]{8}|0[0-7]{3,4}\.\d+\.\d+\.\d+|\d+\.\d+\.\d+\.\d+\s*@|\[(?:::ffff:)?[0-9a-f:.]+\])(?:[:/?#]|$)"),
         where=("query", "body", "header"), owasp=_A10, mitre="T1190"),
    Rule("SSRF-003", "Cloud instance-metadata path or address", "SSRF", 8.5,
         _r(r"169\.254\.169\.254|/latest/(?:meta-data|user-data|api/token)|/computemetadata/v1|/metadata/instance\?api-version|/openstack/latest/(?:meta_data|user_data)|metadata\.(?:google|tencentyun)\.internal|instance-data\b|fd00:ec2::254"),
         where=("path", "query", "body", "header"), owasp=_A10, mitre="T1552.005"),
    Rule("SSRF-004", "Out-of-band callback / DNS-rebinding domain", "SSRF", 6.5,
         _r(r"\b(?:[\w-]+\.)?(?:nip\.io|xip\.io|sslip\.io|localtest\.me|lvh\.me|burpcollaborator\.net|oastify\.com|oast\.(?:pro|live|site|online|fun|me)|interact\.sh|dnslog\.cn|ceye\.io|requestbin\.(?:net|com)|pipedream\.net|canarytokens\.com)\b"),
         where=("query", "body", "header", "path"), owasp=_A10, mitre="T1190"),
    # ---- Known CVE / framework exploit patterns ----
    Rule("CVE-001", "Struts2 / OGNL expression injection", _CVE, 9.5,
         _r(r"[%$]\{\s*\(?\s*#(?:_?memberaccess|context|attr|session|request|parameters|application)|#_memberaccess|\(#\w+=@(?:java|ognl)|@java\.lang\.runtime@|ognlcontext|multipart/form-data'\)\.\(#"),
         owasp=_A06, mitre="T1190"),
    Rule("CVE-002", "Exchange ProxyLogon/ProxyShell indicators", _CVE, 9.0,
         _r(r"\bx-(?:be|anon)resource\b|/autodiscover/autodiscover\.json\?[^ ]*@|/ecp/(?:ddi/)?\w+\.(?:js|svc)\b[^;\r\n]{0,200}(?:x-beresource|ddi)|/owa/auth/x\.js"), owasp=_A06, mitre="T1190"),
    Rule("CVE-003", "Confluence / Atlassian OGNL or template RCE path", _CVE, 9.0,
         _r(r"/template/aui/text-inline\.vm|/pages/createpage-entervariables\.action|/pages/doenterpagevariables\.action|/rest/tinymce/1/macro/preview|/\$\{[^/]{1,120}\}/"), where=("path", "query"), owasp=_A06, mitre="T1190"),
    Rule("CVE-004", "Drupal render-array injection (Drupalgeddon)", _CVE, 9.0,
         _r(r"\[?#(?:post_render|lazy_builder|pre_render|access_callback|value)\]?\s*(?:\[\d*\]\s*)?=|\[#(?:post_render|lazy_builder|pre_render|access_callback)"), where=("query", "body"), owasp=_A06, mitre="T1190"),
    Rule("CVE-005", "VPN / gateway appliance path-traversal exploit", _CVE, 9.0,
         _r(r"/vpn/\.\./vpns/|/vpns/portal/scripts/|/tmui/login\.jsp/\.\.;/|/mgmt/tm/util/bash|/remote/fgt_lang\?lang=|/dana-na/\.\./dana/|/\.\./\.\./\.\./\.\./(?:etc|windows)/|/cgi-bin/\.\./"), where=("path", "query"), owasp=_A06, mitre="T1190"),
    Rule("CVE-006", "WebLogic / Tomcat / JBoss deserialization endpoint abuse", _CVE, 8.5,
         _r(r"/wls-wsat/coordinatorporttype|/_async/asyncresponseservice|/bea_wls_deployment_internal|/console/css/(?:\.|%25?2e)|/invoker/(?:readonly|jmxinvoker)|/jbossmq-httpil|/web-console/invoker"), where=("path",), owasp=_A06, mitre="T1190"),
    Rule("CVE-007", "PHP-CGI argument injection / auto-prepend", _CVE, 9.0,
         _r(r"\xad\s*d\b|\s-d\s+(?:allow_url_include|auto_prepend_file|auto_append_file)|auto_prepend_file\s*=\s*php://input|allow_url_include\s*=\s*(?:1|on)"), owasp=_A06, mitre="T1190"),
    Rule("CVE-008", "Text4Shell / Commons-Text interpolation", _CVE, 9.0,
         _r(r"\$\{\s*(?:script|dns|url|file|resource|xml|prefix|sys|const|localhost|base64decoder|base64encoder)\s*:"), owasp=_A06, mitre="T1190"),
    Rule("CVE-009", "Server-side prototype pollution / React Server Components exploit", _CVE, 8.0,
         _r(r"__proto__\s*[\[\]\"':.=]+\s*(?:then|constructor|status|polluted|isadmin|outputfunctionname|shell|execargv)|\$\d+:__proto__|\"status\"\s*:\s*\"resolved_model\"|constructor\s*\[\s*['\"]?prototype"), where=("query", "body"), owasp=_A06, mitre="T1190"),
    Rule("PROTO-POLL-001", "Prototype pollution key", "Prototype Pollution", 6.5,
         _r(r"(?:^|[\[.\"'&])__proto__(?:$|[\]\.\"'=:&])|constructor\s*(?:\.|\[\s*['\"]?)prototype"), where=("query", "body"), owasp=_A08, mitre="T1190"),
    # ---- PayloadsAllTheThings v3.3 additions (linear-time, low-FP) ----
    Rule("PROTO-POLL-002", "Prototype pollution gadgets / setters", "Prototype Pollution", 8.0,
         _r(r"\b(?:object|function|array|string)\.prototype\b|\b__(?:define|lookup)(?:getter|setter)__\b|\bobject\.setprototypeof\b|"
            r"(?:__proto__|constructor\[['\"]?prototype)['\"\].]{0,16}(?:node_options|execargv|outputfunctionname|escapefunction|sourceurl|mainmodule)"),
         where=("query", "body"), owasp=_A08, mitre="T1190"),
    Rule("PATH-007", "Tomcat ..;/ traversal, Windows UNC/NTLM, file:///", _PATH, 8.5,
         _r(r"\.\.;/|\\\\[a-z0-9._-]{1,64}\\[a-z0-9$]{1,32}\\|\\\\[?.]\\(?:[a-z]:|pipe|globalroot)|\bfile:///"), owasp=_A01, mitre="T1083"),
    Rule("PATH-008", "PHP filter chain / convert.iconv / extra wrappers", _PATH, 8.5,
         _r(r"\bconvert\.iconv\.[a-z0-9._-]+|php://filter/[^&\s]{0,120}(?:zlib\.inflate|string\.rot13|convert\.)|"
            r"\bssh2\.(?:exec|shell|tunnel|sftp)://|\b(?:bzip2|netdoc)://"), owasp=_A03, mitre="T1190"),
    Rule("CMDI-005", "Windows LOLBins & PowerShell stagers", _CMD, 9.0,
         _r(r"\b(?:mshta|rundll32|regsvr32|wmic|cscript|wscript|forfiles|msbuild|installutil|cmstp|vssadmin|wbadmin|wevtutil|nltest|procdump|mimikatz|"
            r"invoke-expression|invoke-webrequest|downloadstring|downloadfile|frombase64string|start-bitstransfer)\b|"
            r"\biex\s*\(|\b(?:powershell|pwsh)(?:\.exe)?\s+-(?:encodedcommand|executionpolicy\s+bypass|ep\s+bypass|windowstyle\s+hidden)\b"),
         owasp=_A03, mitre="T1059.001"),
    Rule("CMDI-006", "Shell evasion (brace expansion, globbing, quote-splitting, inline exec)", _CMD, 8.5,
         _r(r"\{(?:cat|id|whoami|curl|wget|bash|sh|nc|python\d?|perl|php),/[^}]{1,80}\}|"
            r"\{?\$\{(?:phpinfo|system|exec|passthru)\s*\(|"
            r"/\?{2,4}/[a-z?]{1,6}\s+/\?{2,4}/|"
            r"\bc['\"\\]a['\"\\]?t\b|\bw['\"\\]h['\"\\]?oami\b|"
            r"\bawk\s+['\"]begin\s*\{[^}]{0,20}system|--checkpoint-action=exec=|core\.sshcommand=|proxycommand="),
         owasp=_A03, mitre="T1059.004"),
    Rule("SSRF-005", "Extended cloud/K8s/Docker metadata & short IPv4", "SSRF", 8.5,
         _r(r"169\.254\.170\.(?:2|23)|168\.63\.129\.16|/opc/v[12]/instance|100\.100\.100\.200/latest|"
            r"\bkubernetes\.default(?:\.svc)?\b|10\.96\.0\.1|/var/run/secrets/kubernetes\.io|"
            r"unix:///var/run/docker\.sock|metadata-flavor\s*:\s*google|"
            r"\b(?:jar|netdoc|redis|smb)://|"
            r"(?:https?|gopher|dict|ftp)://(?:[^/\s@]*@)?(?:127\.(?:1|0\.1)|0|0177\.1)(?:[:/?#]|$)"),
         where=("path", "query", "body", "header"), owasp=_A10, mitre="T1552.005"),
    Rule("SSRF-006", "IPv6-mapped/ULA SSRF & URL parser confusion", "SSRF", 8.0,
         _r(r"(?:https?|gopher|dict|ftp|ldap|wss?)://(?:[^/\s@]*@)?\[(?:::ffff:(?:127|10|169\.254|192\.168|7f00)|::1?|fe80:|fc00:|fd00:)|"
            r"https?://[^/\s]{1,120}\\@|https?://[^/\s]{1,120}%23@"),
         where=("query", "body", "header"), owasp=_A10, mitre="T1190"),
    Rule("SSTI-002", "Engine-specific SSTI (Freemarker/Velocity/Mako/Smarty/Handlebars/Pug/Thymeleaf/Razor)", "Template Injection", 8.5,
         _r(r"<#(?:assign|include|import)\b|\?api\.|\?new\(\)|freemarker\.template\.utility\.execute|objectconstructor|"
            r"#(?:set|foreach|parse)\s*\(|\$class\.inspect|\bclasstool\b|self\.module\.|lookupproperty|"
            r"(?:global|root)\.process\.mainmodule|smarty_internal_write_file|getstreamvariable|"
            r"beans\.getclass\(\)|_templatereference__context|registerundefinedfiltercallback|"
            r"\{\{\s*dump\s*\(|@\(\s*\d+\s*[*+\-\s]\s*\d+\s*\)|\{\{\s*\[\]\.class|\.class\.mro\s*\(|\.subclasses\s*\("),
         owasp=_A03, mitre="T1190"),
    Rule("EL-001", "Java/Groovy/MVEL/JEXL Expression Language injection", "Template Injection", 8.5,
         _r(r"\$\{\s*(?:pagecontext|applicationscope|sessionscope|facescontext|['\"]{2}\.getclass\(\))|"
            r"\b(?:javax\.el\.elprocessor|scriptenginemanager|org\.mvel2|commons\.jexl|groovy\.lang\.groovyshell|eval\.me\s*\()\b"),
         owasp=_A03, mitre="T1190"),
    Rule("XSS-007", "mXSS, SVG/MathML animate & DOM clobbering", _XSS, 8.0,
         _r(r"</noscript>|<math[^>]{0,80}<mtext|<svg[^>]{0,80}<style|"
            r"<(?:animate|set|foreignobject|maction)\b[^>]{0,120}(?:attributename|xlink:href|actiontype|values)\s*=|"
            r"<a\s+[^>]{0,60}\bid\s*=\s*['\"]?\w+['\"]?[^>]{0,20}><a\s+[^>]{0,60}\bname\s*="),
         owasp=_A03, mitre="T1059.007"),
    Rule("XXE-002", "Billion Laughs / parameter entity / XLink external ref", "XXE", 8.5,
         _r(r"<!entity\s+%?\s*\w+\s+['\"][^'\"]{0,120}&[a-z0-9_]+;|<!entity\s+(?:%\s*\w+|&#x25;)|"
            r"xlink:href\s*=\s*['\"](?:file|php|expect|jar|gopher|dict)://|"
            r"xlink:href\s*=\s*['\"]https?://(?:169\.254|127\.|localhost)"),
         where=("body", "query"), owasp=_A05, mitre="T1190"),
    Rule("XSLT-001", "XSLT injection / extension execution", "XSLT Injection", 8.5,
         _r(r"<xsl:(?:stylesheet|transform|include|import|value-of|for-each)\b|msxsl:script|"
            r"php:function\s*\(|extension-element-prefixes\s*=|system-property\s*\(\s*['\"]xsl:"),
         where=("body", "query"), owasp=_A03, mitre="T1190"),
    Rule("DESER-002", "Java/Fastjson/Jackson/Python/YAML/.NET/Ruby/Node deserialization gadgets", "Deserialization", 8.5,
         _r(r"\"@type\"\s*:\s*\"(?:com\.sun|java\.lang|org\.apache|org\.springframework|bsh\.|groovy\.)|"
            r"\"(?:\$type|py/(?:object|reduce|function|repr))\"\s*:|"
            r"!!python/(?:object|module|new)|!ruby/(?:object|marshalable)|"
            r"_\$\$nd_func\$\$_|__js_function|"
            r"<java[^>]{0,60}xmldecoder|objectdataprovider|binaryformatter|losformatter|soapformatter|"
            r"badattributevalueexpexception|jdbcrowsetimpl|typenamehandling|expandedwrapper|"
            r"activitysurrogateselector|typeconfusedelegate|"
            r"(?:^|[\s,&])c(?:os|posix|subprocess)\r?\n|\bBAh[IK07][A-Za-z0-9+/]{12,}"),
         where=("body", "query", "header"), owasp=_A08, mitre="T1190"),
    Rule("WSHELL-001", "In-body web shell signature", "Web Shell", 9.0,
         _r(r"<\?php\s{0,20}@?(?:eval|assert|system|passthru|shell_exec)\s*\(\s*\$_(?:post|get|request|cookie)|"
            r"gzinflate\s*\(\s*base64_decode\s*\(|"
            r"\b(?:filesman|wsosetcookie|r57shell|c99shell|rebeyond|antsword|godzilla)\b|"
            r"\bexecute\s*\(\s*request\s*\(|\beval\s*\(\s*request\.item"),
         where=("body", "query"), owasp=_A03, mitre="T1505.003"),
    Rule("UPLOAD-001", "Dangerous upload double-extension or path-in-filename", "File Upload Abuse", 8.5,
         _r(r"\.(?:php\d?|phtml|pht|phar|asp|aspx|ashx|asmx|jsp|jspx|cfm|cfc|shtml|htaccess|htpasswd|user\.ini)\.(?:jpg|jpeg|png|gif|pdf|txt|csv)(?:$|\?|&)|"
            r"\.(?:asp|php\d?|jsp);+\.(?:jpg|png|gif)|"
            r"(?:\.\.[/\\])[^/\\]{1,64}\.(?:php\d?|phtml|jsp|asp|aspx|sh|py)(?:$|\?|&)"),
         where=("body", "path"), owasp=_A03, mitre="T1505.003"),
    Rule("SMUG-002", "Embedded raw HTTP request smuggling payload", "Header Injection", 8.0,
         _r(r"0\r\n\r\n(?:get|post|put|delete|head|options)\s+/|http/1\.[01]\r\nhost:"),
         where=("body", "header"), owasp=_A03, mitre="T1190"),
    Rule("CRLF-002", "Email/HTTP response header injection", "Header Injection", 8.0,
         _r(r"\r\n(?:bcc|cc|reply-to|mime-version|content-transfer-encoding|return-path|"
            r"access-control-allow-(?:origin|credentials)|strict-transport-security|"
            r"content-security-policy|refresh|cache-control|transfer-encoding|www-authenticate)\s*:"),
         where=("path", "query", "body", "header"), owasp=_A03, mitre="T1190"),
    Rule("GQL-001", "GraphQL introspection probe", "GraphQL Abuse", 6.5,
         _r(r"\b(?:__schema|__type|introspectionquery|inputfields|possibletypes)\b"),
         where=("query", "body"), owasp=_A05, mitre="T1595"),
    Rule("CSV-001", "CSV / spreadsheet formula injection", "CSV Injection", 7.5,
         _r(r"(?:^|[\s,])(?:=|\+|-|@|%09=)(?:cmd|dde|msexcel|powershell|calc|hyperlink|webservice|importxml|importdata|importhtml|importfeed|importrange)\s*[|(]"),
         where=("query", "body"), owasp=_A03, mitre="T1204.002"),
    Rule("LATEX-001", "LaTeX shell escape / file inclusion injection", "LaTeX Injection", 8.0,
         _r(r"\\(?:input|include|write18|openout|openin|newwrite|catcode|verbatiminput|lstinputlisting)\s*\{|\\href\s*\{\s*run:"),
         where=("query", "body"), owasp=_A03, mitre="T1190"),
    Rule("PROMPT-001", "LLM prompt injection / system-delimiter override", "Prompt Injection", 7.5,
         _r(r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts?|rules|directions)\b|"
            r"\b(?:reveal|print|dump|show)\s+(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions)\b|"
            r"<\|(?:im_start|im_end|system|eot_id|start_header_id)\|>|<<sys>>|\[/?inst\]"),
         where=("query", "body"), owasp="LLM01:2025 Prompt Injection", mitre="T1190"),
    Rule("CVE-011", "MOVEit Transfer SQLi/RCE (CVE-2023-34362)", _CVE, 9.5,
         _r(r"/moveitisapi/moveitisapi\.dll|/guestaccess\.aspx|/human2\.aspx\b|\bx-silock-transaction\b"),
         where=("path", "query", "header"), owasp=_A06, mitre="T1190"),
    Rule("CVE-012", "Ivanti Connect Secure auth bypass/RCE (CVE-2023-46805/2024-21887)", _CVE, 9.5,
         _r(r"/api/v1/totp/user-backup-code/|/api/v1/configuration/users/user-roles/|/api/v1/cav/client/status/|/dana-ws/saml20\.ws"),
         where=("path", "query"), owasp=_A06, mitre="T1190"),
    Rule("CVE-013", "PAN-OS GlobalProtect/expedition exploit (CVE-2024-3400/2024-0012)", _CVE, 9.5,
         _r(r"/ssl-vpn/hipreport\.esp|/php/utils/createremoteappwebsession\.php|/index\.php/\.js\.map|\bsessid=[^;]{0,20}\.\./"),
         where=("path", "query", "header"), owasp=_A06, mitre="T1190"),
    Rule("CVE-014", "Jenkins CLI arbitrary file read/RCE (CVE-2024-23897)", _CVE, 9.5,
         _r(r"/cli\?[^#]{0,60}remoting=false|/scripttext\b|/descriptorbyname/|(?:^|[\s&])@/(?:etc|proc|var|root|home)/|(?:^|[\s&])@[a-z]:\\"),
         where=("path", "query", "body"), owasp=_A06, mitre="T1190"),
    Rule("CVE-015", "Fortinet / Confluence / ProxyNotShell RCE indicators", _CVE, 9.0,
         _r(r"/api/v2/cmdb/system/admin/|/remote/hostcheck_validate|/remote/logincheck|"
            r"/setup/setupadministrator\.action|/json/setup-restore(?:-local)?\.action|"
            r"bootstrapstatusprovider\.applicationconfig\.setupcomplete=false|"
            r"/autodiscover/autodiscover\.json\?[^&\s]{0,80}@[^&\s]{0,80}powershell|\bx-rps-cat\b"),
         where=("path", "query", "header"), owasp=_A06, mitre="T1190"),
    Rule("CVE-016", "PHP-CGI argument injection (CVE-2024-4577) extended", _CVE, 9.0,
         _r(r"(?:^|[\s?&\x00])(?:\xad|-)d\s{0,3}(?:allow_url_include|auto_prepend_file|auto_append_file|cgi\.force_redirect|cgi\.redirect_status_env|disable_functions|open_basedir|safe_mode)\s*="),
         where=("query", "body", "path"), owasp=_A06, mitre="T1190"),
    Rule("CVE-017", "TeamCity / ActiveMQ / OwnCloud / Apache 2021 exploit paths", _CVE, 9.0,
         _r(r"/app/rest/users/id:\d+/tokens/rpc2|;jsp=|classpathxmlapplicationcontext|/apps/graphapi/phpinfo|/(?:icons|cgi-bin)/\.\.?/"),
         where=("path", "query"), owasp=_A06, mitre="T1190"),
    Rule("CVE-018", "Spring Cloud Function router endpoint (CVE-2022-22963)", _CVE, 9.0,
         _r(r"/functionrouter\b"), where=("path",), owasp=_A06, mitre="T1190"),
    Rule("RECON-005", "Cloud/K8s/CI/Spring Actuator/API metadata probe", _RECON, 7.0,
         _r(r"/\.dockerenv(?:$|\?)|/\.kube(?:/config)?|/terraform\.(?:tfstate|tfvars)|/\.(?:terraform|azure|config/gcloud|github/workflows)|"
            r"/(?:jenkinsfile|dockerfile|serverless\.yml|firebase\.json|application(?:-[\w-]+)?\.(?:yml|properties))(?:$|\?)|"
            r"/wp-json/wp/v2/users|/actuator/(?:mappings|beans|configprops|threaddump|loggers|jolokia|restart|refresh|auditevents|caches|metrics|httptrace|prometheus|sessions|scheduledtasks|flyway|liquibase)|"
            r"/debug/pprof|/_profiler|/elmah\.axd|/trace\.axd|/(?:swagger-ui|openapi\.json|v[23]/api-docs|graphiql|playground)|"
            r"/web-inf/web\.xml|/(?:server|tomcat-users)\.xml|/id_(?:dsa|ecdsa|ed25519)|/\.(?:netrc|pgpass|my\.cnf)"),
         where=("path",), owasp=_A05, mitre="T1083"),
)
RULES = RULES + _EXTRA

# Request-structure checks that need parameter *names* ---------------------------------------------
_REDIRECT_PARAM = re.compile(
    r"^(?:url|uri|redirect(?:_?(?:uri|url|to))?|redirecturl|next(?:_?url)?|return(?:_?(?:to|url|path))?|"
    r"returnurl|relaystate|post_logout_redirect_uri|success_url|back_url|service|redir|continue|"
    r"dest(?:ination)?|goto|target|callback|forward|rurl|out|view|link|to|r)$",
    I,
)
_EXTERNAL_URL = re.compile(
    r"^\s*(?:https?:)?[/\\]{2,}(?:[\t ]+/)?([^/\\?#\s]+)|"
    r"^\s*/?(?:https?|ftp):[/\\]{0,2}([^/\\?#\s]+)|"
    r"^\s*/[\t ]+/([^/\\?#\s]+)",
    I,
)


def _host_of(ev: HttpEvent) -> str:
    from src.config import settings
    # Prefer trusted configured host if present when comparing redirect targets
    raw_host = (ev.host or ev.headers.get("host") or "").lower().split(":")[0].removeprefix("www.")
    if settings.trusted_hosts:
        allowed = {h.split(":")[0].removeprefix("www.") for h in settings.trusted_hosts}
        if raw_host and raw_host not in allowed:
            return ""
    return raw_host


def _open_redirect_hits(ev: HttpEvent) -> list[Hit]:
    hits: list[Hit] = []
    own = _host_of(ev)
    for loc, name, value in ev.inspection_targets():
        if loc not in ("query", "body") or not name or not _REDIRECT_PARAM.match(name):
            continue
        n = normalize(value)
        m = _EXTERNAL_URL.match(n.raw_decoded) or _EXTERNAL_URL.match(n.text)
        if not m:
            continue
        raw_authority = (m.group(1) or m.group(2) or m.group(3) or "").strip()
        # Strip userinfo@ so //trusted.com@evil.com resolves to evil.com (not trusted.com)
        host_part = raw_authority.rsplit("@", 1)[-1]
        target = host_part.lower().split(":")[0].removeprefix("www.")
        if target and "." in target and target != own and not (own and target.endswith("." + own)):
            hits.append(Hit(
                "REDIR-001", "Redirect parameter points to an external host", "Open Redirect", 6.0, loc, name,
                _snippet(n.raw_decoded, m), "A01:2021 Broken Access Control", "T1566.002",
            ))
    return hits


_JWT_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,})\.(eyJ[A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]*)")


def _jwt_hits(ev: HttpEvent) -> list[Hit]:
    """Structural O(n) JWT header analyzer (alg:none, unsigned, kid traversal/SQLi, jwk/jku)."""
    import base64
    import json as _json

    hits: list[Hit] = []
    seen_ids: set[str] = set()
    for loc, name, value in ev.inspection_targets():
        if "eyJ" not in value:
            continue
        for m in _JWT_TOKEN_RE.finditer(value[:8192]):
            hdr_b64, _pay_b64, sig_b64 = m.group(1), m.group(2), m.group(3)
            pad = "=" * ((4 - len(hdr_b64) % 4) % 4)
            try:
                hdr = _json.loads(base64.urlsafe_b64decode((hdr_b64 + pad).encode("ascii")).decode("utf-8"))
            except Exception:
                continue
            if not isinstance(hdr, dict):
                continue
            alg = str(hdr.get("alg", "")).strip().lower()
            if (alg == "none" or not sig_b64) and "JWT-001" not in seen_ids:
                seen_ids.add("JWT-001")
                hits.append(Hit(
                    "JWT-001", "JWT alg:none or unsigned token", "JWT Attack", 9.0, loc, name,
                    f"alg={hdr.get('alg')} sig_len={len(sig_b64)}", _A07, "T1552",
                ))
            kid = str(hdr.get("kid", ""))
            has_bad_kid = bool(kid and any(tok in kid for tok in ("../", "..\\", "'", '"', ";", "|", "$", "\x00", "/dev/null")))
            if (has_bad_kid or "jwk" in hdr or "jku" in hdr or "x5u" in hdr) and "JWT-002" not in seen_ids:
                seen_ids.add("JWT-002")
                detail = "kid traversal/injection" if has_bad_kid else "embedded jwk/jku/x5u header"
                hits.append(Hit(
                    "JWT-002", "JWT header tampering (kid/jwk/jku/x5u)", "JWT Attack", 9.0, loc, name,
                    detail, _A07, "T1190",
                ))
    return hits


_GQL_ALIAS_RE = re.compile(r"\b[A-Za-z_]\w*\s*:\s*[A-Za-z_]\w*")
_GQL_BATCH_RE = re.compile(r'"query"\s*:')


def _graphql_hits(ev: HttpEvent) -> list[Hit]:
    """Structural O(n) GraphQL abuse check: alias overloading, query batching, deep nesting."""
    raw = ev.body if ev.body and ("query" in ev.body or "{" in ev.body) else ""
    if not raw or len(raw) < 20:
        return []
    aliases = len(_GQL_ALIAS_RE.findall(raw[:16384]))
    batches = len(_GQL_BATCH_RE.findall(raw[:16384]))
    depth = max_depth = 0
    for ch in raw[:16384]:
        if ch == "{":
            depth += 1
            if depth > max_depth:
                max_depth = depth
        elif ch == "}":
            depth = max(0, depth - 1)
    if batches >= 5 or aliases >= 8 or max_depth >= 8:
        detail = f"batches={batches} aliases={aliases} depth={max_depth}"
        return [Hit("GQL-002", "GraphQL batching / alias / deep-nesting abuse", "GraphQL Abuse", 7.5,
                    "body", "", detail, _A05, "T1499")]
    return []


def _log4j_fast_hits(ev: HttpEvent) -> list[Hit]:
    """Linear-time nested obfuscation check for Log4Shell bypassing fixed gap regexes."""
    hits: list[Hit] = []
    for loc, name, value in ev.inspection_targets():
        if "${" not in value:
            continue
        low = normalize(value).text
        # Count nested ${...:-...} lookup wrappers (legit templates rarely nest 2+ inside one expr)
        if low.count(":-") >= 2 and ("j" in low and "n" in low and "d" in low and "i" in low):
            hits.append(Hit(
                "LOG4J-002", "Obfuscated nested Log4Shell lookup", "Log4Shell / JNDI", 10.0, loc, name,
                low[:120], _A06, "T1190",
            ))
            break
    return hits


def _honeypot_hits(ev: HttpEvent) -> list[Hit]:
    from src.config import settings
    path = normalize(ev.path).text.lower().rstrip("/")
    for trap in settings.honeypot_paths:
        if trap and (path == trap or path.startswith(trap + "/")):
            return [Hit("HONEY-001", "Request to honeypot URL (no legitimate user links here)", "Honeypot Trigger", 9.5, "path", "", trap,
                        "A05:2021 Security Misconfiguration", "T1595")]
    return []


_BY_LOCATION: dict[str, tuple[Rule, ...]] = {
    loc: tuple(r for r in RULES if loc in r.where) for loc in ("path", "query", "body", "header")
}

# Non-semantic scores for the structure of a request ("Protocol Anomaly")
RISKY_METHODS = {"TRACE", "TRACK", "CONNECT", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "DEBUG"}


def _snippet(text: str, m: re.Match[str], width: int = 70) -> str:
    a = max(0, m.start() - 15)
    b = min(len(text), m.end() + width - 15)
    return text[a:b]


@lru_cache(maxsize=8192)
def _cached_norm(value: str) -> Normalized:
    return normalize(value)


_SCAN_CHUNK = 8192
_SCAN_OVERLAP = 512
_SCAN_MAX = 65536


def _iter_windows(text: str):
    """Yield overlapping 8 KB chunks up to 64 KB so padding cannot hide payloads past 8 KB."""
    cap = min(len(text), _SCAN_MAX)
    if cap <= _SCAN_CHUNK:
        yield text[:cap]
        return
    step = _SCAN_CHUNK - _SCAN_OVERLAP
    for start in range(0, cap, step):
        yield text[start:min(start + _SCAN_CHUNK, cap)]
        if start + _SCAN_CHUNK >= cap:
            break


def scan_value(location: str, name: str, value: str) -> tuple[list[Hit], Normalized]:
    """Scan a single request surface. Returns hits and the normalised form."""
    if not value:
        return [], Normalized("", "")
    n = _cached_norm(value) if len(value) < 2000 else normalize(value)
    hits: list[Hit] = []
    # scan decoded text (case-preserved for evidence) using IGNORECASE patterns
    haystacks = (n.text, n.raw_decoded) if n.raw_decoded.lower() != n.text else (n.text,)
    seen: set[str] = set()
    rules = _BY_LOCATION.get(location, ())
    for hay in haystacks:
        for chunk in _iter_windows(hay):
            for rule in rules:
                if rule.id in seen:
                    continue
                m = rule.pattern.search(chunk)
                if m:
                    seen.add(rule.id)
                    hits.append(Hit(rule.id, rule.name, rule.category, rule.weight, location, name,
                                    _snippet(chunk, m)[:140], rule.owasp, rule.mitre))
    # encoding obfuscation is itself a signal when combined with other hits
    if hits and "multi_encoded" in n.flags:
        hits.append(Hit("EVASION-001", "Multi-layer encoding evasion", "Evasion", 3.0, location, name,
                        f"{n.rounds} decode rounds", "A03:2021 Injection", "T1027"))
    if hits and "comment_obfuscation" in n.flags:
        hits.append(Hit("EVASION-002", "Inline-comment obfuscation", "Evasion", 3.0, location, name, "/**/ comment", "A03:2021 Injection", "T1027"))
    if "overlong_utf8" in n.flags:
        hits.append(Hit("EVASION-003", "Overlong UTF-8 encoding smuggling", "Evasion", 5.5, location, name, "overlong UTF-8 sequence", "A03:2021 Injection", "T1027"))
    return hits, n


def scan_event(ev: HttpEvent) -> list[Hit]:
    """Run every rule against every attacker-controlled surface of a request."""
    hits: list[Hit] = []
    # structure-level checks
    if ev.method in RISKY_METHODS:
        hits.append(Hit("PROTO-002", f"Unusual HTTP method {ev.method}", "Protocol Anomaly", 5.5, "method", "", ev.method, _A05, "T1190"))
    if len(ev.url) > 4096:
        hits.append(Hit("PROTO-003", "Excessively long URL (possible overflow/fuzzing)", "Protocol Anomaly", 4.0, "path", "", f"{len(ev.url)} bytes", _A05, "T1190"))
    te = ev.headers.get("transfer-encoding", "").strip().lower()
    if te and "content-length" in ev.headers:
        hits.append(Hit("PROTO-001", "Request-smuggling header combination (TE+CL)", "Protocol Anomaly", 6.5, "header", "transfer-encoding", "TE + CL", _A05, "T1190"))
    if te and te not in ("chunked", "identity", "gzip", "deflate", "compress"):
        hits.append(Hit("SMUG-001", "Obfuscated Transfer-Encoding / H2C smuggling", "Header Injection", 8.0, "header", "transfer-encoding", te[:60], _A05, "T1190"))
    elif ev.headers.get("upgrade", "").strip().lower() == "h2c" and "http2-settings" in ev.headers:
        hits.append(Hit("SMUG-001", "HTTP/2 cleartext (H2C) upgrade smuggling", "Header Injection", 8.0, "header", "upgrade", "h2c", _A05, "T1190"))
    if "x-middleware-subrequest" in ev.headers:
        hits.append(Hit("CVE-010", "Next.js middleware-bypass header (CVE-2025-29927)", _CVE, 9.0, "header", "x-middleware-subrequest",
                        ev.headers["x-middleware-subrequest"][:60], _A06, "T1190"))
    if "next-action" in ev.headers and ev.body and ("__proto__" in ev.body or "constructor" in ev.body or "$ACTION_REF_" in ev.body):
        hits.append(Hit("CVE-019", "React Server Components / React2Shell action exploit", _CVE, 9.0, "header", "next-action",
                        ev.headers["next-action"][:60], _A06, "T1190"))
    if normalize(ev.path).text.rstrip("/") == "/cli" and "remoting=false" in normalize(ev.query).text:
        hits.append(Hit("CVE-014", "Jenkins CLI arbitrary file read/RCE (CVE-2024-23897)", _CVE, 9.5, "path", "",
                        "/cli?remoting=false", _A06, "T1190"))
    hits.extend(_open_redirect_hits(ev))
    hits.extend(_honeypot_hits(ev))
    hits.extend(_jwt_hits(ev))
    hits.extend(_graphql_hits(ev))
    hits.extend(_log4j_fast_hits(ev))
    for loc, name, value in ev.inspection_targets():
        # Cookie values are scanned as one string; accept header only for evasion probes
        if loc == "header" and name in ("accept", "accept-language", "accept-encoding", "content-type") and len(value) < 120 and "${" not in value and "()" not in value:
            continue
        h, _ = scan_value(loc, name, value)
        if name and SENSITIVE_PARAM.search(name):
            # random passwords/tokens contain every special-char combo; trust only strong rules there
            h = [x for x in h if x.weight >= 8.0]
        hits.extend(h)
        # also scan param *names* (e.g. ?<script>=1 or ?id'or'1'='1=x)
        if loc in ("query", "body") and name:
            nh, _ = scan_value(loc, f"{name}(name)", name)
            hits.extend(nh)
    return hits


def combine_weights(hits: list[Hit]) -> float:
    """Noisy-OR of rule weights -> 0..1 signature score."""
    keep = 1.0
    best_per_rule: dict[str, float] = {}
    for h in hits:
        best_per_rule[h.rule_id] = max(best_per_rule.get(h.rule_id, 0.0), h.weight)
    for w in best_per_rule.values():
        keep *= 1.0 - min(w / 10.0, 0.995) * 0.97
    return 1.0 - keep


_PRIORITY = [
    "Known CVE Exploit", "Honeypot Trigger", "Remote Code Execution", "Log4Shell / JNDI", "Shellshock",
    "Command Injection", "Web Shell", "File Upload Abuse", "SQL Injection", "NoSQL Injection",
    "Deserialization", "XXE", "XSLT Injection", "Template Injection", "SSRF", "JWT Attack",
    "Cross-Site Scripting", "LDAP Injection", "XPath Injection", "SSI Injection", "Path Traversal",
    "Prototype Pollution", "Open Redirect", "Header Injection", "GraphQL Abuse", "CSV Injection",
    "LaTeX Injection", "Prompt Injection", "Recon / Scanner", "Protocol Anomaly",
]


def dominant_category(hits: list[Hit]) -> str | None:
    """Highest single-rule weight wins; ties go to the more dangerous class (RCE > CMDi > SQLi > ... )."""
    best: dict[str, tuple[float, float]] = {}
    for h in hits:
        if h.category == "Evasion":
            continue
        mx, tot = best.get(h.category, (0.0, 0.0))
        best[h.category] = (max(mx, h.weight), tot + h.weight)
    if not best:
        return None
    rank = {c: i for i, c in enumerate(_PRIORITY)}
    return max(best, key=lambda c: (best[c][0], -rank.get(c, 99), best[c][1]))

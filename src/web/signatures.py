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


_SQLI = "SQL Injection"
_XSS = "Cross-Site Scripting"
_PATH = "Path Traversal"
_CMD = "Command Injection"
_RECON = "Recon / Scanner"
_A03 = "A03:2021 Injection"
_A01 = "A01:2021 Broken Access Control"
_A05 = "A05:2021 Security Misconfiguration"
_A06 = "A06:2021 Vulnerable Components"
_A10 = "A10:2021 SSRF"

RULES: tuple[Rule, ...] = (
    # ---------------------------- SQL injection ----------------------------
    Rule("SQLI-001", "UNION SELECT query stitching", _SQLI, 9.5, _r(r"\bunion\b(?:\s+(?:all|distinct))?\s+select\b"), owasp=_A03, mitre="T1190"),
    Rule("SQLI-002", "Boolean tautology (OR/AND x=x)", _SQLI, 8.5,
         _r(r"(?:['\"`)]|\b)\s*(?:or|and|\|\||&&)\s*['\"`(]?\s*(\w+)['\"`)]?\s*(?:=|like|<>|!=)\s*['\"`(]?\s*\1\b|"
            r"['\"]\s*\)*\s*(?:or|and)\s*\(*\s*['\"]?\w{0,12}['\"]?\s*\)*\s*(?:=|<>|!=|like)\s*\(*\s*['\"]?\w|"
            r"['\")\d]\s*(?:or|and)\s+(?:true|false|null|\d+)\s*(?:--|#|\)|;|/\*|$)|"
            r"\bor\s+\d+\s*--|['\"]\s*(?:and|or)\s+\S+\s+is\s+(?:not\s+)?null"), owasp=_A03, mitre="T1190"),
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
    Rule("SQLI-011", "NoSQL operator injection", _SQLI, 7.0, _r(r"\[\s*\$(?:ne|gt|lt|gte|lte|regex|where|exists|in|nin)\s*\]|^\$(?:ne|gt|lt|regex|where|exists)$|\{\s*['\"]?\$(?:ne|gt|where|regex)['\"]?\s*:"), owasp=_A03, mitre="T1190"),
    # ---------------------------- XSS ----------------------------
    Rule("XSS-001", "<script> element", _XSS, 9.0, _r(r"<\s*/?\s*script\b"), owasp=_A03, mitre="T1059.007"),
    Rule("XSS-002", "Inline event handler in tag", _XSS, 9.0,
         _r(r"<[^>]{0,200}?\bon[a-z]{3,20}\s*=|['\"\s/]on(?:error|load|click|mouse\w+|focus\w*|blur|toggle|start|begin|animation\w*|pointer\w+|key\w+|input|change|submit|reset|select|abort|unload|resize|scroll|wheel|drag\w*|drop|copy|cut|paste|play\w*|pause|ended|loadstart|loadeddata|loadedmetadata)\s*=\s*['\"]?[^&\s>]*"), owasp=_A03, mitre="T1059.007"),
    Rule("XSS-003", "javascript:/vbscript:/data: URI scheme", _XSS, 7.5, _r(r"(?:^|[\s\"'=(])(?:javascript|vbscript|livescript)\s*:|data\s*:\s*text/html|data\s*:[^,]{0,40}base64[^,]*,\s*phd"), owasp=_A03, mitre="T1059.007"),
    Rule("XSS-004", "Dangerous HTML element", _XSS, 7.0, _r(r"<\s*(?:iframe|object|embed|svg|math|img|video|audio|body|details|marquee|isindex|link|meta|style|base|form|input|button|textarea|frameset|applet|xml|template)\b[^>]*"), owasp=_A03, mitre="T1059.007"),
    Rule("XSS-005", "JS sink / DOM access", _XSS, 6.0, _r(r"\b(?:document\s*\.\s*(?:cookie|domain|location|write(?:ln)?)|window\s*\.\s*location|\.innerhtml|eval\s*\(|settimeout\s*\(|setinterval\s*\(|string\s*\.\s*fromcharcode|atob\s*\(|alert\s*[(`]|prompt\s*[(`]|confirm\s*\(|fetch\s*\(|xmlhttprequest)"), owasp=_A03, mitre="T1059.007"),
    Rule("XSS-006", "CSS expression / srcdoc / formaction vector", _XSS, 6.5, _r(r"expression\s*\(|\bsrcdoc\s*=|\bformaction\s*=|-moz-binding|behavior\s*:\s*url"), owasp=_A03, mitre="T1059.007"),
    # ---------------------------- Path traversal / LFI / RFI ----------------------------
    Rule("PATH-001", "Directory traversal sequence", _PATH, 8.0, _r(r"(?:^|[/\\;=\s\"'])\.\.(?:[/\\]|$)|\.\.[/\\]{1,2}\.\.|(?:[/\\])\.\.\.?(?:[/\\]|$)"), owasp=_A01, mitre="T1083"),
    Rule("PATH-002", "Sensitive OS file reference", _PATH, 9.0,
         _r(r"/etc/(?:passwd|shadow|group|hosts|issue|motd|sudoers|ssh|nginx|apache2|my\.cnf|crontab)|/proc/(?:self|\d+|version|cpuinfo)|/var/(?:log|www|lib/mysql)/|\b(?:boot\.ini|win\.ini|system32|sam|ntuser\.dat)\b|c:[/\\]+(?:windows|boot|inetpub|winnt)|\.\./(?:\.\./)*(?:etc|windows|winnt|boot)"), owasp=_A01, mitre="T1083"),
    Rule("PATH-003", "PHP / protocol wrapper (LFI/RFI)", _PATH, 9.0, _r(r"\b(?:php|expect|zip|phar|data|glob|file|gopher|dict|jar|ogg|rar|zlib|compress\.\w+)://|php://(?:filter|input|fd|memory)"), owasp=_A03, mitre="T1190"),
    Rule("PATH-004", "Null-byte file extension bypass", _PATH, 7.5, _r(r"\x00\.?\w{0,6}"), owasp=_A01, mitre="T1190"),
    Rule("PATH-005", "Remote file inclusion (URL in include-style param)", _PATH, 7.0, _r(r"(?:^|=)\s*(?:https?|ftp)://[^\s&]+\.(?:php|txt|inc|asp|aspx|jsp|cgi|pl|sh)(?:\?|$|\s)"), where=("query", "body"), owasp=_A03, mitre="T1190"),
    Rule("PATH-006", "Absolute system path or server config file reference", _PATH, 7.0,
         _r(r"(?:^|[=\s\"'(;|])/(?:etc|proc|sys|root|boot|private/etc|var/(?:adm|log|run|spool|lib|mail|www)|usr/(?:local|lib|share|bin|sbin|etc)|dev/(?:null|zero|random|urandom|tcp|mem|sd\w)|bin|sbin)(?:/|$)|"
            r"(?:^|[=\s\"'(;|])[a-z]:[\\/]+(?:windows|winnt|boot|inetpub|program|php|apache|xampp|wamp|users)|\\\\(?:windows|winnt|php|apache|xampp|inetpub)\\|"
            r"\b(?:httpd|apache2?|nginx|my|mysql|php|proftpd|vsftpd|sshd?_config|smb|named|resolv)\.(?:conf|ini|cnf)\b|\bwp-config\b|\b(?:access|error)[_.]log\b|\.htpasswd\b"), owasp=_A01, mitre="T1083"),
    # ---------------------------- Command / code injection ----------------------------
    Rule("CMDI-001", "Shell metacharacter + command", _CMD, 9.0,
         _r(r"(?:;|\||&&|\|\||`|\$\(|%0a|\n|\r)\s*(?:/?(?:usr/)?(?:s?bin/)?)?(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|netcat|bash|sh|zsh|dash|python\d?|perl|php|ruby|node|powershell|pwsh|cmd(?:\.exe)?|ping|nslookup|dig|echo|chmod|chown|rm|mkdir|cp|mv|tftp|ftp|telnet|netstat|ifconfig|ipconfig|dir|type|net\s+(?:user|localgroup)|sleep|passwd|sudo|su|kill|xterm|nmap|base64|env|printenv|systeminfo|tasklist|reg\s+query|certutil|bitsadmin)\b"), owasp=_A03, mitre="T1059"),
    Rule("CMDI-002", "Shell interpreter / path reference", _CMD, 8.0, _r(r"/bin/(?:ba|z|da|k|c|tc)?sh\b|\bcmd(?:\.exe)?\s*/c\b|\bpowershell(?:\.exe)?\s+-(?:e|enc|c|nop|w)|/usr/bin/(?:python|perl|php|wget|curl|nc)\b"), owasp=_A03, mitre="T1059"),
    Rule("CMDI-003", "Shell variable / IFS evasion", _CMD, 7.0, _r(r"\$\{?ifs\}?|\$\{[a-z_]+:[-=+?]|\$'\\x[0-9a-f]{2}|\bbase64\s+-d\b|\|\s*(?:ba)?sh\b"), owasp=_A03, mitre="T1059"),
    Rule("CMDI-004", "Server-side code execution function (PHP/JSP/Py)", _CMD, 8.5,
         _r(r"<\?(?:php|=)|\b(?:eval|assert|system|passthru|shell_exec|popen|proc_open|pcntl_exec|exec)\s*\(\s*['\"$]|\bbase64_decode\s*\(|runtime\s*\.\s*getruntime\s*\(\s*\)\s*\.\s*exec|processbuilder|__import__\s*\(|os\s*\.\s*(?:system|popen)\s*\(|subprocess\s*\."), owasp=_A03, mitre="T1059"),
    # ---------------------------- Other injection classes ----------------------------
    Rule("LDAP-001", "LDAP filter injection", "LDAP Injection", 7.5, _r(r"[)(]\s*\(+\s*[|&!]\s*\(*\s*\w+\s*=|\)\s*\(\s*[|&!]\s*\(|\(\s*[|&!]\s*\(\s*\w+\s*=|\*\s*\)\s*\(\s*\w+\s*=|\(\s*(?:uid|cn|objectclass|mail|sn|samaccountname)\s*=\s*\*\s*\)"), owasp=_A03, mitre="T1190"),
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
    Rule("DESER-001", "Java/PHP/.NET serialized-object marker", "Deserialization", 7.5, _r(r"\brO0AB[A-Za-z0-9+/]{10,}|\bo:\d+:\"[\w\\]+\":\d+:\{|\bac ed 00 05\b|aced0005|__viewstate\b.*[a-z0-9+/]{80,}|\bysoserial\b"), owasp="A08:2021 Software and Data Integrity Failures", mitre="T1190"),
    # ---------------------------- Recon / probing ----------------------------
    Rule("RECON-001", "Known security-scanner user-agent", _RECON, 6.5,
         _r(r"\b(?:sqlmap|nikto|nmap(?:\s+scripting)?|masscan|acunetix|nessus|openvas|wpscan|dirbuster|dirb|gobuster|ffuf|wfuzz|feroxbuster|nuclei|zgrab|havij|arachni|w3af|zaproxy|owasp[\s_-]?zap|burp(?:suite)?|hydra|metasploit|commix|jaeles|xsstrike|paros|webinspect|appscan|netsparker|skipfish|whatweb|fimap|joomscan|droopescan|cmsmap|brutus|medusa|libwww-perl|pangolin|grabber|sqlninja|dotdotpwn|vega)\b"), where=("header",), owasp=_A05, mitre="T1595"),
    Rule("RECON-002", "Sensitive file / VCS / config probe", _RECON, 7.0,
         _r(r"/\.(?:git|svn|hg|bzr|env|aws|ssh|docker|npmrc|htpasswd|htaccess|ds_store|bash_history|idea|vscode|gitlab-ci\.yml|travis\.yml)(?:/|$|\.|\?)|/(?:wp-config\.php|config\.php|configuration\.php|settings\.py|web\.config|appsettings\.json|\.?database\.yml|docker-compose\.ya?ml|id_rsa|credentials|secrets?\.(?:json|ya?ml)|composer\.(?:json|lock)|package-lock\.json|backup\.(?:sql|zip|tar|tgz))(?:$|\?|~|\.bak)|\.(?:bak|old|orig|save|swp|sql|dump|tar\.gz|tgz|rar|7z|pem|key|p12|pfx|log)(?:$|\?|~)"), where=("path",), owasp=_A05, mitre="T1083"),
    Rule("RECON-003", "Admin panel / known-vulnerable endpoint probe", _RECON, 6.0,
         _r(r"/(?:phpmyadmin|pma|myadmin|adminer|phpinfo|info)\.php|/(?:phpmyadmin|pma|adminer|manager/html|jmx-console|web-console|invoker/jmxinvokerservlet|solr/admin|actuator/(?:env|heapdump|shutdown|gateway)|server-status|server-info|\.well-known/\.\./|cgi-bin/(?:\.\.|test-cgi|php|bash|admin)|boaform|hnap1|_ignition/execute-solution|vendor/phpunit/|containers/json|api/v1/pods|console/login|jenkins/script|script(?:/|$)|axis2/axis2-admin|struts2?-showcase|druid/index|ecp/|owa/auth|autodiscover/autodiscover\.json|remote/login|fgt_lang|vpn/\.\./|mgmt/tm/|rest/v1/.*search|wls-wsat|_async/asyncresponseservice|cfide/administrator|fckeditor|ckfinder|elfinder)"), where=("path",), owasp=_A05, mitre="T1190"),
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
         _r(r"\bx-(?:be|anon)resource\b|/autodiscover/autodiscover\.json\?[^ ]*@|/ecp/(?:ddi/)?\w+\.(?:js|svc)\b.*(?:x-beresource|ddi)|/owa/auth/x\.js"), owasp=_A06, mitre="T1190"),
    Rule("CVE-003", "Confluence / Atlassian OGNL or template RCE path", _CVE, 9.0,
         _r(r"/template/aui/text-inline\.vm|/pages/createpage-entervariables\.action|/pages/doenterpagevariables\.action|/rest/tinymce/1/macro/preview|/%24%7b[^/]*%7d/"), where=("path", "query"), owasp=_A06, mitre="T1190"),
    Rule("CVE-004", "Drupal render-array injection (Drupalgeddon)", _CVE, 9.0,
         _r(r"\[?#(?:post_render|lazy_builder|pre_render|access_callback|value)\]?\s*(?:\[\d*\]\s*)?=|(?:\[|%5b)#(?:post_render|lazy_builder|pre_render|access_callback)"), where=("query", "body"), owasp=_A06, mitre="T1190"),
    Rule("CVE-005", "VPN / gateway appliance path-traversal exploit", _CVE, 9.0,
         _r(r"/vpn/\.\./vpns/|/vpns/portal/scripts/|/tmui/login\.jsp/\.\.;/|/mgmt/tm/util/bash|/remote/fgt_lang\?lang=|/dana-na/\.\./dana/|/\.\./\.\./\.\./\.\./(?:etc|windows)/|/cgi-bin/\.%2e/"), where=("path", "query"), owasp=_A06, mitre="T1190"),
    Rule("CVE-006", "WebLogic / Tomcat / JBoss deserialization endpoint abuse", _CVE, 8.5,
         _r(r"/wls-wsat/coordinatorporttype|/_async/asyncresponseservice|/bea_wls_deployment_internal|/console/css/%25?2e|/invoker/(?:readonly|jmxinvoker)|/jbossmq-httpil|/web-console/invoker"), where=("path",), owasp=_A06, mitre="T1190"),
    Rule("CVE-007", "PHP-CGI argument injection / auto-prepend", _CVE, 9.0,
         _r(r"\xad\s*d\b|\s-d\s+(?:allow_url_include|auto_prepend_file|auto_append_file)|auto_prepend_file\s*=\s*php://input|allow_url_include\s*=\s*(?:1|on)"), owasp=_A06, mitre="T1190"),
    Rule("CVE-008", "Text4Shell / Commons-Text interpolation", _CVE, 9.0,
         _r(r"\$\{\s*(?:script|dns|url|file|resource|xml|prefix|sys|const|localhost|base64decoder|base64encoder)\s*:"), owasp=_A06, mitre="T1190"),
    Rule("CVE-009", "Server-side prototype pollution / React Server Components exploit", _CVE, 8.0,
         _r(r"__proto__\s*[\[\]\"':.=]+\s*(?:then|constructor|status|polluted|isadmin|outputfunctionname|shell|execargv)|\$\d+:__proto__|\"status\"\s*:\s*\"resolved_model\"|constructor\s*\[\s*['\"]?prototype"), where=("query", "body"), owasp=_A06, mitre="T1190"),
    Rule("PROTO-POLL-001", "Prototype pollution key", "Prototype Pollution", 6.5,
         _r(r"(?:^|[\[.\"'&])__proto__(?:$|[\]\.\"'=:&])|constructor\s*(?:\.|\[\s*['\"]?)prototype"), where=("query", "body"), owasp="A08:2021 Software and Data Integrity Failures", mitre="T1190"),
)
RULES = RULES + _EXTRA

# Request-structure checks that need parameter *names* ---------------------------------------------
_REDIRECT_PARAM = re.compile(r"^(?:url|uri|redirect(?:_?(?:uri|url|to))?|next|return(?:_?(?:to|url|path))?|returnurl|continue|dest(?:ination)?|goto|target|callback|forward|rurl|out|view|link|to|r)$", I)
_EXTERNAL_URL = re.compile(r"^\s*(?:https?:)?[/\\]{2,}([^/\\?#\s@]+)|^\s*https?://(?:[^/\s@]*@)?([^/\\?#\s:]+)", I)


def _host_of(ev: HttpEvent) -> str:
    h = (ev.host or ev.headers.get("host") or "").lower()
    return h.split(":")[0].removeprefix("www.")


def _open_redirect_hits(ev: HttpEvent) -> list[Hit]:
    hits: list[Hit] = []
    own = _host_of(ev)
    for loc, name, value in ev.inspection_targets():
        if loc not in ("query", "body") or not name or not _REDIRECT_PARAM.match(name):
            continue
        n = normalize(value)
        m = _EXTERNAL_URL.match(n.text)
        if not m:
            continue
        target = (m.group(1) or m.group(2) or "").lower().split(":")[0].removeprefix("www.")
        if target and target != own and not (own and target.endswith("." + own)):
            hits.append(Hit("REDIR-001", "Redirect parameter points to an external host", "Open Redirect", 5.0, loc, name,
                            _snippet(n.text, m), "A01:2021 Broken Access Control", "T1566.002"))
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


def scan_value(location: str, name: str, value: str) -> tuple[list[Hit], Normalized]:
    """Scan a single request surface. Returns hits and the normalised form."""
    if not value:
        return [], Normalized("", "")
    n = _cached_norm(value) if len(value) < 2000 else normalize(value)
    hits: list[Hit] = []
    # scan decoded text (case-preserved for evidence) using IGNORECASE patterns
    haystacks = (n.text, n.raw_decoded) if n.raw_decoded.lower() != n.text else (n.text,)
    seen: set[str] = set()
    for rule in _BY_LOCATION.get(location, ()):
        for hay in haystacks:
            m = rule.pattern.search(hay[:8192])
            if m:
                if rule.id in seen:
                    break
                seen.add(rule.id)
                hits.append(Hit(rule.id, rule.name, rule.category, rule.weight, location, name,
                                _snippet(hay, m)[:140], rule.owasp, rule.mitre))
                break
    # encoding obfuscation is itself a signal when combined with other hits
    if hits and "multi_encoded" in n.flags:
        hits.append(Hit("EVASION-001", "Multi-layer encoding evasion", "Evasion", 3.0, location, name,
                        f"{n.rounds} decode rounds", "A03:2021 Injection", "T1027"))
    if hits and "comment_obfuscation" in n.flags:
        hits.append(Hit("EVASION-002", "Inline-comment obfuscation", "Evasion", 3.0, location, name, "/**/ comment", "A03:2021 Injection", "T1027"))
    return hits, n


def scan_event(ev: HttpEvent) -> list[Hit]:
    """Run every rule against every attacker-controlled surface of a request."""
    hits: list[Hit] = []
    # structure-level checks
    if ev.method in RISKY_METHODS:
        hits.append(Hit("PROTO-002", f"Unusual HTTP method {ev.method}", "Protocol Anomaly", 3.5, "method", "", ev.method, _A05, "T1190"))
    if len(ev.url) > 4096:
        hits.append(Hit("PROTO-003", "Excessively long URL (possible overflow/fuzzing)", "Protocol Anomaly", 4.0, "path", "", f"{len(ev.url)} bytes", _A05, "T1190"))
    if "transfer-encoding" in ev.headers and "content-length" in ev.headers:
        hits.append(Hit("PROTO-001", "Request-smuggling header combination", "Protocol Anomaly", 6.5, "header", "transfer-encoding", "TE + CL", _A05, "T1190"))
    if "x-middleware-subrequest" in ev.headers:
        hits.append(Hit("CVE-010", "Next.js middleware-bypass header (CVE-2025-29927)", _CVE, 9.0, "header", "x-middleware-subrequest",
                        ev.headers["x-middleware-subrequest"][:60], _A06, "T1190"))
    hits.extend(_open_redirect_hits(ev))
    hits.extend(_honeypot_hits(ev))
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


_PRIORITY = ["Known CVE Exploit", "Honeypot Trigger", "Remote Code Execution", "Log4Shell / JNDI", "Shellshock", "Command Injection", "SQL Injection", "Deserialization",
             "XXE", "Template Injection", "SSRF", "Web Shell", "Cross-Site Scripting", "LDAP Injection", "XPath Injection",
             "SSI Injection", "Path Traversal", "Prototype Pollution", "Open Redirect", "Header Injection", "Recon / Scanner", "Protocol Anomaly"]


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

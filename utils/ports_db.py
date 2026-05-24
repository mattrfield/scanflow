"""Port/service database — service names, descriptions, and nmap-style top port lists."""

# Ordered top-1000 ports by frequency (derived from nmap-services)
TOP_1000_PORTS = [
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080,
    1723, 111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 465, 548, 113, 81,
    6001, 10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554, 26, 1433,
    49152, 2001, 515, 8008, 49154, 1027, 5666, 646, 5000, 5631, 631, 49153,
    8081, 2049, 88, 79, 5800, 106, 2121, 1110, 49155, 6000, 513, 990, 5357,
    427, 49156, 543, 544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009,
    7070, 5190, 3000, 5432, 1900, 3986, 13, 1029, 9, 5051, 6646, 49157, 1028,
    873, 1755, 2717, 4899, 9100, 119, 37, 1000, 3001, 5901, 100, 4001, 8010,
    2869, 4045, 30303, 52822, 1723, 2222, 4000, 5002, 6881, 8082, 8083, 8090,
    8181, 8888, 9090, 9091, 9100, 9200, 9300, 9418, 27017, 27018, 27019,
    28017, 50000, 50070, 50075, 61616, 2375, 2376, 4243, 5984, 6379, 7474,
    8086, 8088, 9042, 9092, 11211, 15672, 15673, 25672, 28015, 29015, 5672,
    15674, 5671, 5673, 1883, 8883, 4369, 4567, 8069, 8161, 61613, 61614,
    3267, 3268, 3269, 49158, 49159, 49160, 49161, 49162, 8291, 49163, 49164,
    49165, 49166, 49167, 49175, 49176, 2048, 3000, 8384, 22222, 32769, 32770,
    32771, 32772, 32773, 32774, 32775, 49400, 1058, 1059, 1099, 7001, 7002,
    8161, 9060, 9080, 47001, 1194, 4500, 500, 1701, 1900, 5353, 17185, 10000,
    10001, 10002, 10003, 10004, 10005, 10010, 10050, 10051, 10110, 10243,
    10566, 11371, 12000, 12443, 13783, 14147, 14942, 16080, 17001, 18181,
    18183, 18888, 19350, 19780, 19801, 19842, 20000, 20031, 20221, 20222,
    20828, 21571, 22939, 23502, 24444, 24800, 25734, 25735, 26214, 27000,
    27352, 27353, 27355, 28201, 30000, 30718, 30951, 31038, 31337, 32400,
    33899, 34571, 34572, 34573, 35500, 38292, 40193, 40911, 41511, 42510,
    44176, 44442, 44443, 44501, 45100, 48080, 49999, 50001, 50002, 50003,
    50006, 50300, 50389, 50500, 50636, 50800, 51103, 51493, 52673, 52848,
    52869, 53000, 54045, 54328, 55055, 55056, 55555, 55600, 56737, 56738,
    57294, 57797, 58080, 60020, 60443, 61532, 62078, 63331, 64623, 64680,
    65000, 65129, 65389,
    # Filling to ensure common attack surface ports included
    161, 162, 123, 69, 137, 138, 520, 521, 623, 69, 123, 161, 177, 194,
    1080, 1194, 1433, 1434, 1521, 1723, 2323, 3268, 3269, 3306, 3389, 3690,
    4444, 4445, 5000, 5432, 5985, 5986, 6443, 7080, 7443, 8085, 8089, 8096,
    8097, 8098, 8099, 8100, 8443, 8888, 9200, 9443, 9870, 10250, 10255,
    16992, 16993, 17990, 4786, 6783, 7547, 7548, 8291, 8728, 8729, 8899,
]

# Remove duplicates and sort-preserving uniqueness
seen = set()
_deduped = []
for p in TOP_1000_PORTS:
    if p not in seen:
        seen.add(p)
        _deduped.append(p)
TOP_1000_PORTS = _deduped

TOP_100_PORTS = [
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080,
    1723, 111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 465, 548, 113, 81,
    6001, 10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554, 26, 1433,
    49152, 2001, 515, 8008, 49154, 1027, 5666, 646, 5000, 5631, 631, 49153,
    8081, 2049, 88, 79, 5800, 106, 2121, 1110, 49155, 6000, 513, 990, 5357,
    427, 49156, 543, 544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009,
    7070, 5190, 3000, 5432, 1900, 3986, 13, 1029, 9, 5051, 6646, 49157, 1028,
    873, 1755, 2717, 4899, 9100, 119, 37,
]


# Service names and human-readable descriptions
SERVICE_DB: dict[int, dict] = {
    # Web
    80:    {"name": "http",    "desc": "Web server (HTTP)",          "risk": "medium"},
    443:   {"name": "https",   "desc": "Secure web server (HTTPS)",  "risk": "low"},
    8080:  {"name": "http-alt","desc": "Alternate HTTP / HTTP proxy", "risk": "medium"},
    8443:  {"name": "https-alt","desc": "Alternate HTTPS",           "risk": "low"},
    8000:  {"name": "http-alt","desc": "Development web server",     "risk": "medium"},
    8008:  {"name": "http",    "desc": "Alternate HTTP",             "risk": "medium"},
    8081:  {"name": "http-proxy","desc": "HTTP proxy / alt web",     "risk": "medium"},
    8888:  {"name": "http-alt","desc": "HTTP alternate / Jupyter",   "risk": "medium"},
    8090:  {"name": "http-alt","desc": "HTTP alternate port",        "risk": "medium"},
    # Remote access
    22:    {"name": "ssh",     "desc": "Secure Shell (SSH)",         "risk": "medium"},
    23:    {"name": "telnet",  "desc": "Telnet — unencrypted remote", "risk": "high"},
    3389:  {"name": "rdp",    "desc": "Remote Desktop (RDP)",        "risk": "high"},
    5900:  {"name": "vnc",    "desc": "VNC remote desktop",          "risk": "high"},
    5800:  {"name": "vnc-http","desc": "VNC via HTTP interface",     "risk": "high"},
    22222: {"name": "ssh-alt", "desc": "SSH on non-standard port",   "risk": "medium"},
    2222:  {"name": "ssh-alt", "desc": "SSH on non-standard port",   "risk": "medium"},
    # File transfer
    21:    {"name": "ftp",    "desc": "File Transfer Protocol (FTP)","risk": "high"},
    990:   {"name": "ftps",   "desc": "FTP over SSL",                "risk": "medium"},
    2049:  {"name": "nfs",    "desc": "Network File System",         "risk": "high"},
    445:   {"name": "smb",    "desc": "Windows file sharing (SMB)",  "risk": "high"},
    139:   {"name": "netbios","desc": "NetBIOS session service",     "risk": "high"},
    873:   {"name": "rsync",  "desc": "rsync file sync service",     "risk": "medium"},
    548:   {"name": "afp",    "desc": "Apple Filing Protocol",       "risk": "medium"},
    # Mail
    25:    {"name": "smtp",   "desc": "Email sending (SMTP)",        "risk": "medium"},
    587:   {"name": "submission","desc": "Email submission (SMTP)",  "risk": "low"},
    465:   {"name": "smtps",  "desc": "Secure email (SMTP/SSL)",     "risk": "low"},
    110:   {"name": "pop3",   "desc": "Email retrieval (POP3)",      "risk": "medium"},
    995:   {"name": "pop3s",  "desc": "Secure email retrieval",      "risk": "low"},
    143:   {"name": "imap",   "desc": "Email access (IMAP)",         "risk": "medium"},
    993:   {"name": "imaps",  "desc": "Secure email access (IMAP)",  "risk": "low"},
    # DNS & directory
    53:    {"name": "dns",    "desc": "Domain Name System (DNS)",    "risk": "medium"},
    389:   {"name": "ldap",   "desc": "LDAP directory service",      "risk": "high"},
    636:   {"name": "ldaps",  "desc": "Secure LDAP",                 "risk": "medium"},
    3268:  {"name": "msft-gc","desc": "MS Global Catalog (LDAP)",    "risk": "medium"},
    3269:  {"name": "msft-gc-ssl","desc": "MS Global Catalog (SSL)", "risk": "medium"},
    # Databases
    3306:  {"name": "mysql",  "desc": "MySQL database server",       "risk": "high"},
    5432:  {"name": "postgresql","desc": "PostgreSQL database",      "risk": "high"},
    1433:  {"name": "mssql",  "desc": "Microsoft SQL Server",        "risk": "high"},
    1521:  {"name": "oracle", "desc": "Oracle database listener",    "risk": "high"},
    27017: {"name": "mongodb","desc": "MongoDB database",            "risk": "high"},
    6379:  {"name": "redis",  "desc": "Redis in-memory datastore",   "risk": "high"},
    9200:  {"name": "elasticsearch","desc": "Elasticsearch HTTP API","risk": "high"},
    9300:  {"name": "elasticsearch","desc": "Elasticsearch cluster", "risk": "high"},
    5984:  {"name": "couchdb","desc": "CouchDB HTTP API",            "risk": "high"},
    9042:  {"name": "cassandra","desc": "Cassandra native transport","risk": "high"},
    11211: {"name": "memcached","desc": "Memcached caching server",  "risk": "high"},
    # Windows / AD
    135:   {"name": "msrpc", "desc": "MS Remote Procedure Call",     "risk": "high"},
    88:    {"name": "kerberos","desc": "Kerberos authentication",    "risk": "medium"},
    # VPN / tunneling
    1723:  {"name": "pptp",  "desc": "PPTP VPN",                     "risk": "medium"},
    1194:  {"name": "openvpn","desc": "OpenVPN",                     "risk": "low"},
    500:   {"name": "isakmp","desc": "IKE / IPSec VPN negotiation",  "risk": "low"},
    4500:  {"name": "ipsec-nat","desc": "IPSec NAT traversal",       "risk": "low"},
    # Monitoring / management
    161:   {"name": "snmp",  "desc": "Network management (SNMP)",    "risk": "high"},
    162:   {"name": "snmptrap","desc": "SNMP trap receiver",         "risk": "high"},
    10000: {"name": "webmin","desc": "Webmin admin panel",           "risk": "high"},
    5666:  {"name": "nrpe",  "desc": "Nagios remote plugin executor","risk": "medium"},
    9100:  {"name": "jetdirect","desc": "HP JetDirect / printing",   "risk": "medium"},
    631:   {"name": "ipp",   "desc": "Internet Printing Protocol",   "risk": "low"},
    515:   {"name": "printer","desc": "Line Printer Daemon",         "risk": "medium"},
    # Misc services
    111:   {"name": "rpcbind","desc": "RPC portmapper",              "risk": "high"},
    7:     {"name": "echo",  "desc": "Echo service (test)",          "risk": "low"},
    9:     {"name": "discard","desc": "Discard / null service",      "risk": "low"},
    13:    {"name": "daytime","desc": "Daytime protocol",            "risk": "low"},
    37:    {"name": "time",  "desc": "Time protocol",                "risk": "low"},
    79:    {"name": "finger","desc": "Finger user info service",     "risk": "medium"},
    113:   {"name": "ident", "desc": "Ident / auth service",         "risk": "medium"},
    119:   {"name": "nntp",  "desc": "Usenet news transfer",         "risk": "medium"},
    179:   {"name": "bgp",   "desc": "Border Gateway Protocol",      "risk": "medium"},
    199:   {"name": "smux",  "desc": "SNMP Unix multiplexer",        "risk": "low"},
    427:   {"name": "svrloc","desc": "Service Location Protocol",    "risk": "low"},
    513:   {"name": "rlogin","desc": "Remote login (rlogin)",        "risk": "high"},
    514:   {"name": "rsh",   "desc": "Remote shell (rsh)",           "risk": "high"},
    543:   {"name": "klogin","desc": "Kerberos login",               "risk": "medium"},
    544:   {"name": "kshell","desc": "Kerberos remote shell",        "risk": "medium"},
    554:   {"name": "rtsp",  "desc": "Real Time Streaming Protocol", "risk": "low"},
    646:   {"name": "ldp",   "desc": "Label Distribution Protocol",  "risk": "low"},
    873:   {"name": "rsync", "desc": "rsync file synchronization",   "risk": "medium"},
    993:   {"name": "imaps", "desc": "Secure IMAP",                  "risk": "low"},
    995:   {"name": "pop3s", "desc": "Secure POP3",                  "risk": "low"},
    1025:  {"name": "NFS",   "desc": "NFS or IIS (Windows)",         "risk": "medium"},
    1026:  {"name": "dcom",  "desc": "Windows DCOM service",         "risk": "medium"},
    1027:  {"name": "dcom",  "desc": "Windows DCOM service",         "risk": "medium"},
    1028:  {"name": "dcom",  "desc": "Windows DCOM service",         "risk": "medium"},
    1029:  {"name": "dcom",  "desc": "Windows DCOM service",         "risk": "medium"},
    1080:  {"name": "socks", "desc": "SOCKS proxy server",           "risk": "high"},
    1110:  {"name": "nfsd",  "desc": "NFS daemon",                   "risk": "medium"},
    1720:  {"name": "h323",  "desc": "H.323 VoIP signaling",         "risk": "low"},
    1755:  {"name": "mms",   "desc": "Microsoft Media Services",     "risk": "low"},
    1883:  {"name": "mqtt",  "desc": "MQTT IoT messaging",           "risk": "high"},
    2000:  {"name": "cisco-sccp","desc": "Cisco SCCP / Cisco phone", "risk": "low"},
    2001:  {"name": "dc",    "desc": "Data Channel / telnet alt",    "risk": "medium"},
    2049:  {"name": "nfs",   "desc": "Network File System",          "risk": "high"},
    2121:  {"name": "ftp-alt","desc": "FTP on non-standard port",    "risk": "high"},
    2375:  {"name": "docker","desc": "Docker API (unauthenticated!)", "risk": "critical"},
    2376:  {"name": "docker-tls","desc": "Docker API (TLS)",         "risk": "medium"},
    3000:  {"name": "dev-server","desc": "Dev server (Rails/Node/etc)","risk": "medium"},
    3128:  {"name": "squid", "desc": "Squid HTTP proxy",             "risk": "medium"},
    3690:  {"name": "svn",   "desc": "Subversion (SVN) server",     "risk": "medium"},
    4444:  {"name": "krb524","desc": "Commonly used by malware/C2",  "risk": "critical"},
    4567:  {"name": "tram",  "desc": "Often used by dev servers",    "risk": "medium"},
    4899:  {"name": "radmin","desc": "Radmin remote admin",          "risk": "high"},
    5001:  {"name": "commplex-link","desc": "Dev server / iPerf",    "risk": "low"},
    5060:  {"name": "sip",   "desc": "SIP VoIP signaling",           "risk": "medium"},
    5353:  {"name": "mdns",  "desc": "mDNS / Bonjour / Zeroconf",   "risk": "low"},
    5357:  {"name": "wsdapi","desc": "Windows Web Services API",     "risk": "low"},
    5631:  {"name": "pcanywheredata","desc": "pcAnywhere remote",    "risk": "high"},
    5632:  {"name": "pcanywherestat","desc": "pcAnywhere status",    "risk": "high"},
    5672:  {"name": "amqp",  "desc": "RabbitMQ AMQP messaging",      "risk": "medium"},
    5985:  {"name": "winrm", "desc": "Windows Remote Management",   "risk": "high"},
    5986:  {"name": "winrm-https","desc": "Windows RM (HTTPS)",     "risk": "high"},
    6000:  {"name": "x11",   "desc": "X Window System display",      "risk": "high"},
    6001:  {"name": "x11:1", "desc": "X Window System display :1",   "risk": "high"},
    6379:  {"name": "redis", "desc": "Redis key-value store",        "risk": "critical"},
    6443:  {"name": "kubernetes","desc": "Kubernetes API server",    "risk": "high"},
    6881:  {"name": "bittorrent","desc": "BitTorrent P2P",           "risk": "low"},
    7001:  {"name": "weblogic","desc": "Oracle WebLogic server",     "risk": "high"},
    7547:  {"name": "cwmp",  "desc": "TR-069 router management",     "risk": "high"},
    8009:  {"name": "ajp13", "desc": "Apache JServ Protocol",        "risk": "high"},
    8086:  {"name": "influxdb","desc": "InfluxDB HTTP API",          "risk": "high"},
    8088:  {"name": "radan-http","desc": "HTTP alternate",           "risk": "medium"},
    8161:  {"name": "activemq","desc": "ActiveMQ admin console",     "risk": "high"},
    8291:  {"name": "winbox","desc": "MikroTik Winbox",              "risk": "high"},
    8728:  {"name": "mikrotik","desc": "MikroTik API",               "risk": "high"},
    9090:  {"name": "prometheus","desc": "Prometheus metrics / Cockpit","risk": "medium"},
    9092:  {"name": "kafka", "desc": "Apache Kafka messaging",       "risk": "high"},
    9418:  {"name": "git",   "desc": "Git protocol server",          "risk": "medium"},
    10250: {"name": "kubelet","desc": "Kubernetes Kubelet API",      "risk": "critical"},
    11211: {"name": "memcached","desc": "Memcached (often unauth!)", "risk": "critical"},
    15672: {"name": "rabbitmq-mgmt","desc": "RabbitMQ management",   "risk": "high"},
    27017: {"name": "mongodb","desc": "MongoDB (often no auth!)",    "risk": "critical"},
    50070: {"name": "hdfs",  "desc": "Hadoop HDFS NameNode HTTP",    "risk": "high"},
    61616: {"name": "activemq","desc": "ActiveMQ broker",            "risk": "high"},
}


def get_service_name(port: int, protocol: str = "tcp") -> str:
    if port in SERVICE_DB:
        return SERVICE_DB[port]["name"]
    return "unknown"


def get_service_desc(port: int) -> str:
    if port in SERVICE_DB:
        return SERVICE_DB[port]["desc"]
    return ""


def get_risk_level(port: int) -> str:
    if port in SERVICE_DB:
        return SERVICE_DB[port].get("risk", "unknown")
    return "unknown"


def get_top_ports(n: int) -> list:
    if n <= 100:
        return TOP_100_PORTS[:n]
    return TOP_1000_PORTS[:n]

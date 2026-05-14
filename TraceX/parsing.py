import pandas as pd
import re


#? Part 1 : Parsing the log file

pattern = re.compile(
    r'(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<url>\S+) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) '
    r'(?P<size>\S+) '
    r'"(?P<referer>[^"]*)" '    # ← ajouté
    r'"(?P<user_agent>[^"]*)"'  # ← ajouté
)

def parse_log_line(line):
    m = pattern.match(line)
    if not m:
        return None
    d = m.groupdict()
    # if d['timestamp'].startswith('24') :
    d["timestamp"] = pd.to_datetime(d["timestamp"], format="%d/%b/%Y:%H:%M:%S %z")
    d["status"]    = int(d["status"])
    d["size"]      = int(d["size"]) if d["size"] != "-" else 0
    return d
    # else :
    #     return None

def load_logs(filepath):
    rows = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            row = parse_log_line(line.strip())
            if row:
                rows.append(row)
    return pd.DataFrame(rows)

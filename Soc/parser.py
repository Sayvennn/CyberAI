import re
import pandas as pd

def parse_apache_log(file_path, limit=1000, chunk_size=5000):

    pattern = re.compile(
        r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<url>\S+)'
    )

    records = []
    count = 0

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:

            m = pattern.search(line)
            if m:
                records.append(m.groupdict())
                count += 1

            # stop global limit
            if count >= limit:
                break

            # yield par batch (mémoire optimisée)
            if len(records) >= chunk_size:
                yield pd.DataFrame(records)
                records = []

    if records:
        yield pd.DataFrame(records)
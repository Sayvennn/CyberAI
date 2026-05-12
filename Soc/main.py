from CyberAI.Soc.parser import parse_apache_log
from CyberAI.Soc.threat_intel import ThreatIntel
from CyberAI.Soc.rules_engine import RulesEngine
from CyberAI.Soc.risk_scorer import RiskScorer

def run_soc(filepath):

    # 1. parsing
    df = parse_apache_log(filepath)

    # 2. threat intel
    ti = ThreatIntel()
    df = ti.enrich(df)

    # 3. rules engine
    rules = RulesEngine()
    df = rules.detect(df)

    # 4. scoring
    scorer = RiskScorer()
    df = scorer.score(df)

    return df


if __name__ == "__main__":

    df = run_soc("data/logs.csv")

    print(df[["ip","url","soc_sqli","soc_xss","score","decision"]])
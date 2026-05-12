import os
import pandas as pd
from CyberAI.Soc.parser import parse_apache_log
from CyberAI.Soc.rules_engine import RulesEngine
from CyberAI.Soc.risk_scorer import RiskScorer
# from threat_intel import ThreatIntel  # 👈 On désactive l'API pour l'instant

file_path = r"C:\Users\YG\OneDrive\Bureau\API_Intelligent\CyberAI\access.log"

# Chargement de l'échantillon (1000 lignes pour tester la logique)
df = pd.concat(parse_apache_log(file_path, limit=10000000), ignore_index=True)

print(f"✅ Logs chargés : {df.shape}")

# 1. Analyse locale (Regex pour XSS, SQLi, LFI, CMD)
engine = RulesEngine()
df = engine.analyze(df)

# 2. On saute l'étape ThreatIntel (AbuseIPDB) pour éviter le quota
# ti = ThreatIntel()
# df = ti.enrich(df) 
df["abuse_score"] = 0 # Valeur par défaut car pas d'API

# 3. Calcul du score basé uniquement sur les détections locales
scorer = RiskScorer()
df = scorer.score(df)

# 4. Affichage des résultats XSS uniquement pour vérification
print("\n--- Analyse des attaques détectées ---")
columns_to_show = ["ip", "url", "soc_xss", "soc_lfi", "soc_cmd", "soc_sqli", "score", "decision"]
pd.set_option('display.max_columns', None)
# On filtre pour ne voir que les lignes où une attaque est suspectée
detections = df[df['score'] > 0]

if not detections.empty:
    print(detections[columns_to_show].head(20))
else:
    print("Zero attaque détectée. Essayez d'ajouter un test XSS dans vos logs.")
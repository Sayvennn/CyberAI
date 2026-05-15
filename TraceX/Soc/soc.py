import pandas as pd
from .rules_engine import RulesEngine
from .risk_scorer import RiskScorer
from .threat_intel import ThreatIntel

LIMITES_ANALYSE = 10

def analyze_logs(
    df: pd.DataFrame,
    score_threshold: float = 0,
    top_n: int = 20,
) -> pd.DataFrame:
    """
    Charge et analyse un fichier de logs Apache.

    Args:
        df:               DataFrame contenant les logs à analyser   .
        score_threshold:  Score minimum pour qu'un événement soit retenu.
        top_n:            Nombre de lignes à afficher dans le résumé.

    Returns:
        DataFrame contenant uniquement les événements détectés (score > threshold).
    """

    # 2. Analyse par règles SOC (XSS, SQLi, LFI, CMD)
    engine = RulesEngine()
    df = engine.analyze(df[:min(LIMITES_ANALYSE, len(df))].copy()) # Limitation du nombre de lignes analysées

    # 3. ThreatIntel désactivé — valeur par défaut
    try :
        intel = ThreatIntel()
        df = intel.enrich(df)
    except Exception as e:
        print("API request failed")

    # 4. Calcul du score de risque
    scorer = RiskScorer()
    df = scorer.score(df)

    # 5. Filtrage des détections
    columns_to_show = ["ip", "url", "soc_xss", "soc_lfi", "soc_cmd", "soc_sqli", "score", "decision"]
    detections = df[df["score"] > score_threshold]

    # 6. Résumé console
    print("\n--- Analyse des attaques détectées ---")
    pd.set_option("display.max_columns", None)
    if not detections.empty:
        print(detections[columns_to_show].head(top_n))
        return detections[columns_to_show]
    print("Aucune attaque détectée. Essayez d'ajouter un test XSS dans vos logs.")
    return []


# ── Point d'entrée ────────────────────────────────────────────────────────────
# if __name__ == "__main__":
#     FILE_PATH = r"C:\Users\YG\OneDrive\Bureau\API_Intelligent\CyberAI\access.log"
#     results = analyze_logs(FILE_PATH)
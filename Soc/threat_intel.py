import requests
from CyberAI.Soc.config import ABUSEIPDB_KEY, ABUSEIPDB_URL

class ThreatIntel:

    def __init__(self):
        self.cache = {}

    def get_abuse_score(self, ip):
        # Vérification du cache
        if ip in self.cache:
            return self.cache[ip]

        # Si on dépasse le quota gratuit durant la session (1000 requêtes)
        if len(self.cache) >= 950: # On garde une marge
            return 0

        headers = {
            "Key": ABUSEIPDB_KEY,
            "Accept": "application/json"
        }
        params = {"ipAddress": ip, "maxAgeInDays": 90}

        try:
            response = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=5)
            
            if response.status_code == 429:
                print("🚨 Quota AbuseIPDB épuisé pour aujourd'hui.")
                return 0
            
            if response.status_code != 200:
                return 0

            data = response.json()
            score = data.get("data", {}).get("abuseConfidenceScore", 0)
            self.cache[ip] = score # On met en cache
            return score

        except Exception:
            return 0

    def enrich(self, df):
        # --- L'ASTUCE EST ICI ---
        # 1. On récupère uniquement les IPs UNIQUES du million de lignes
        unique_ips = df["ip"].unique()
        print(f"🔍 Analyse de {len(unique_ips)} IPs uniques sur {len(df)} logs...")

        # 2. On n'interroge l'API que pour ces IPs uniques
        reputation_map = {ip: self.get_abuse_score(ip) for ip in unique_ips}

        # 3. On "mappe" les résultats sur tout le DataFrame d'un coup (très rapide)
        df["abuse_score"] = df["ip"].map(reputation_map)
        
        # 4. Décision
        df["is_malicious_ip"] = (df["abuse_score"] > 70).astype(int)

        return df
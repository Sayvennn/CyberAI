# importation 
import pandas as pd
import numpy as np
import urllib.parse
import gc
import psutil

def count_params(url):
    if '?' not in url:
        return 0
    query = url.split('?')[1]   # prendre ce qui est après le ?
    if not query:               # si vide après le ?
        return 0
    # compter les vraies paires clé=valeur
    params = [p for p in query.split('&') if p and '=' in p]
    return len(params)
def extract_url_features(df):
    # Décoder l'URL (ton log a des %20, %D9... encodés)
    df["url_decoded"] = df["url"].apply(
        lambda x: urllib.parse.unquote(x)
    )

    # Longueur
    df["url_length"]         = df["url"].str.len()
    df["url_decoded_length"] = df["url_decoded"].str.len()

    # Ratio encodage (URL très encodée = suspect)
    df["url_encode_ratio"] = (
        ( df["url_length"] - df["url_decoded_length"]) / (df["url_length"] + 1)
    )

    # Paramètres GET
    df["has_query_string"] = df["url"].str.contains(r"\?", regex=True).astype(int)
    df['query_param_count'] = df['url'].apply(count_params)
    df["query_length"] = df["url"].apply(
        lambda x: len(x.split("?")[1]) if "?" in x else 0
    )

    # Profondeur du path
    df["path_depth"] = df["url"].apply(
        lambda x: len(x.split("?")[0].split("/")) - 1
    )

    df['deep_path'] = (df['path_depth'] > 6).astype(np.int8)
    
    # Caractères spéciaux suspects
    df["special_char_count"] = df["url"].str.count(r"[<>'\";(){}|\\]")
    df["has_pipe"]            = df["url"].str.contains(r"\|").astype(int) 
    df["has_dot_dot"]         = df["url"].str.contains(r"\.\.").astype(int)

    return df
#? http features
def extract_http_features(df):
    # Encoder la méthode HTTP
    method_map = {"GET": 0, "POST": 1, "PUT": 2, "DELETE": 3,
                  "HEAD": 4, "OPTIONS": 5, "PATCH": 6}
    df["method_encoded"] = df["method"].map(method_map).fillna(7)

    # Catégories de status code
    df["is_success"]    = df["status"].between(200, 299).astype(int)
    df["is_redirect"]   = df["status"].between(300, 399).astype(int)
    df["is_client_err"] = df["status"].between(400, 499).astype(int)
    df["is_server_err"] = df["status"].between(500, 599).astype(int)
    df["is_forbidden"]  = (df["status"] == 403).astype(int)
    df["is_not_found"]  = (df["status"] == 404).astype(int)

    # Taille de la réponse
    df['response_size_log']  = np.log1p(df['size']).astype(np.float32)
    df["is_empty_response"]   = (df["size"] == 0).astype(int)

    # User-Agent
    # Remplacer toutes les variantes manquantes par 'unknown'
    df['user_agent'] = df['user_agent'].replace(['', '-', np.nan], 'unknown')
    df["ua_length"]       = df["user_agent"].str.len()
    df["is_bot"]          = df["user_agent"].str.contains(
        r"bot|crawler|spider|scraper|ahrefsbot|semrushbot|"
        r"googlebot|bingbot|yandex", case=False, na=False
    ).astype(int)
    df["is_empty_ua"]     = (df["user_agent"] == "unknown").astype(int)
    df["is_curl_wget"]    = df["user_agent"].str.contains(
        r"curl|wget|python-requests|libwww", case=False, na=False
    ).astype(int)

    # Referer
    df["has_referer"] = (df["referer"] != "-").astype(int)

    return df
#? Temporal features
def extract_temporal_features(df):
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values(["ip", "timestamp"]).reset_index(drop=True)

    # Heure / jour
    df["hour"]       = df["timestamp"].dt.hour
    df['hour_sin'] = np.sin(2 * np.pi * df['hour'] / 24)
    df['hour_cos'] = np.cos(2 * np.pi * df['hour'] / 24)
    
    df["day_of_week"] = df["timestamp"].dt.dayofweek
    df["is_night"]   = df["hour"].between(0, 6).astype(int)
    df["is_weekend"]  = (df["day_of_week"] >= 5).astype(int)

    df.drop(columns=['hour', 'day_of_week'], inplace=True)

    # Δt entre requêtes consécutives par IP (en secondes)
    df["delta_t_clipped"] = (
        df.groupby("ip")["timestamp"]
        .diff()
        .dt.total_seconds()
        .fillna(0).clip(upper=3600)
    )
    df['delta_t_log'] = np.log1p(df['delta_t_clipped']).astype(np.float32)
    # df["delta_t_clipped"] = df["delta_t"].clip(upper=3600)  # cap à 1h

    # Fenêtre glissante 5 min par IP
    df = df.set_index("timestamp")
    df["req_last_5min"] = (
        df.groupby("ip")["method"]
        .transform(lambda x: x.rolling("5min").count())
    )
    df = df.reset_index()

    return df

#? extract IP features
def extract_ip_features(df):
    # Agrégats par IP
    ip_stats = df.groupby("ip").agg(
        ip_total_requests   = ("url", "count"),
        ip_unique_urls      = ("url", "nunique"),
        ip_error_rate       = ("is_client_err", "mean"),
        ip_forbidden_rate   = ("is_forbidden", "mean"),
        ip_avg_url_length   = ("url_length", "mean"),
        ip_avg_delta_t      = ("delta_t_clipped", "mean"),
        ip_std_delta_t      = ("delta_t_clipped", "std"),
        ip_bot_flag         = ("is_bot", "max"),
    ).reset_index()

    # Diversité des URLs (0 = toujours même URL, 1 = toutes différentes)
    ip_stats["ip_url_diversity"] = (
        ip_stats["ip_unique_urls"] / ip_stats["ip_total_requests"]
    )
    ip_stats["ip_std_delta_t"] = ip_stats["ip_std_delta_t"].fillna(0)
    # Régularité (std faible = bot/brute force)
    ip_stats["ip_regularity"] = 1 / (ip_stats["ip_std_delta_t"] + 1)

    df = df.merge(ip_stats, on="ip", how="left")
    return df
#? Session features
def create_session_id(df, window_minutes=30):
    df = df.sort_values(["ip", "timestamp"])

    # Arrondir le timestamp à la fenêtre (ex: 30 min)
    df["time_window"] = df["timestamp"].dt.floor(f"{window_minutes}min")

    # Session = IP + User-Agent + fenêtre temporelle
    df["session_id"] = (
        df["ip"] + "|" +
        df["user_agent"].str[:50] +  # premiers 50 chars du UA
        "|" +
        df["time_window"].astype(str)
    )

    return df

def extract_session_features(df):
    df=create_session_id(df)
    session_stats = df.groupby("session_id").agg(
        sess_total_requests = ("url", "count"),
        sess_unique_urls    = ("url", "nunique"),
        sess_error_rate     = ("is_client_err", "mean"),
        sess_forbidden_rate = ("is_forbidden", "mean"),
        sess_avg_delta_t    = ("delta_t_clipped", "mean"),
        sess_std_delta_t    = ("delta_t_clipped", "std"),
    ).reset_index()

    session_stats['sess_avg_dt_log']    = np.log1p(session_stats['sess_avg_delta_t']).astype(np.float32)
    session_stats['sess_std_dt_log']    = np.log1p(session_stats['sess_std_delta_t']).astype(np.float32)
    session_stats["sess_url_diversity"] = (
        session_stats["sess_unique_urls"] /
        session_stats["sess_total_requests"]
    )
    session_stats["sess_regularity"] = (
        1 / (session_stats["sess_std_delta_t"].fillna(0) + 1)
    )
    session_stats["sess_std_delta_t"]=session_stats["sess_std_delta_t"].fillna(0)

    df = df.merge(session_stats, on="session_id", how="left")
    return df

 #? building features + Optimazing 

# ── 1. Optimiser les types AVANT tout
def optimize_dtypes(df):
    # ── 1.1. Diagnostic mémoire
    ram = psutil.virtual_memory()
    print(f"RAM totale     : {ram.total / 1024**3:.1f} GB")
    print(f"RAM disponible : {ram.available / 1024**3:.1f} GB")
    print(f"DataFrame actuel : {df.memory_usage(deep=True).sum() / 1024**2:.0f} MB")
    # int8 pour les booléens (1 byte au lieu de 8)
    bool_cols = [
        'has_query_string', 'has_pipe', 'has_dot_dot',
        'is_client_err', 'is_server_err', 'is_forbidden',
        'is_not_found', 'is_bot', 'is_empty_ua', 'is_curl_wget',
        'is_night', 'is_weekend'
    ]
    for col in bool_cols:
        if col in df.columns:
            df[col] = df[col].astype(np.int8)

    # float32 pour les décimaux (4 bytes au lieu de 8)
    float_cols = [
        'url_encode_ratio', 'delta_t_clipped', 'req_last_5min',
        'ip_error_rate', 'ip_forbidden_rate', 'ip_regularity',
        'ip_avg_delta_t', 'ip_url_diversity',
        'sess_error_rate', 'sess_forbidden_rate',
        'sess_avg_delta_t', 'sess_std_delta_t',
        'sess_url_diversity', 'sess_regularity',
        'hour_sin', 'hour_cos'
    ]
    for col in float_cols:
        if col in df.columns:
            df[col] = df[col].astype(np.float32)

    # int16 pour status et petits entiers
    small_int_cols = ['status', 'method_encoded', #'path_depth',
                      'query_param_count', 'special_char_count']
    for col in small_int_cols:
        if col in df.columns:
            df[col] = df[col].astype(np.int16)

    return df
# ── 3. build_features avec gc entre chaque étape 
def build_features(df):

    df = extract_url_features(df)
    print(f"Après url_features     : {df.memory_usage(deep=True).sum() / 1024**2:.0f} MB")
    gc.collect()

    df = extract_http_features(df)
    print(f"Après http_features    : {df.memory_usage(deep=True).sum() / 1024**2:.0f} MB")
    gc.collect()

    df = extract_temporal_features(df)
    print(f"Après temporal_features: {df.memory_usage(deep=True).sum() / 1024**2:.0f} MB")
    gc.collect()

    df = extract_ip_features(df)
    print(f"Après ip_features      : {df.memory_usage(deep=True).sum() / 1024**2:.0f} MB")
    gc.collect()

    df = extract_session_features(df)
    print(f"Après session_features : {df.memory_usage(deep=True).sum() / 1024**2:.0f} MB")
    gc.collect()

    return optimize_dtypes(df)[FEATURE_COLS]

#! Features Col
FEATURE_COLS = [
    # URL (5 features)
    "url_length",           #  représente la taille globale
    "url_encode_ratio",     #  détecte l'encodage suspect
    "query_param_count",    #  nombre de paramètres
    "special_char_count",   #  chars suspects
    "deep_path",            #  remplace path_depth

    # HTTP (5 features)
    "method_encoded",       #  type de requête
    "is_client_err",        #  erreurs 4xx
    "is_server_err",        #  erreurs 5xx (garder — signal différent)
    "response_size_log",    #  taille réponse normalisée
    "is_bot",               #  détection bot
    "is_empty_ua",          #  UA vide = suspect
    "is_curl_wget",         #  outil automatisé
    "has_referer",          #  contexte navigation

    # Temporel (5 features)
    "hour_sin",             #  heure cyclique
    "hour_cos",             #  heure cyclique
    "is_night",             #  activité nocturne
    "is_weekend",           #  activité weekend
    "req_last_5min",        #  burst détection
    "delta_t_log",   

    # IP (4 features)
    "ip_total_requests",    #  volume global IP
    "ip_error_rate",        #  taux erreurs IP
    "ip_forbidden_rate",    #  tentatives accès protégé
    "ip_url_diversity",     #  diversité URLs
    "ip_regularity",        #  régularité = signal bot

    # Session (5 features)
    "sess_total_requests",  #  volume session
    "sess_error_rate",      #  taux erreurs session
    "sess_url_diversity",   #  diversité URLs session
    "sess_regularity",      #  régularité session
    "sess_avg_dt_log",      #  vitesse session normalisée
    "sess_std_dt_log",      #  variance vitesse = signal bot
    "sess_forbidden_rate"   #→ corrélé ip_forbidden_rate
]
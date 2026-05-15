def preparer_reponse_api(df_soc: pd.DataFrame, df_ml: pd.DataFrame) -> dict:
    """
    Combine les résultats du SOC et du ML pour générer le payload JSON de l'API.
    """

    df_soc["ml_score"] = df_ml["ml_score"]
    df_soc["ml_anomaly"] = df_ml["ml_anomaly"]
    
    df_soc["global_alert"] = ((df_soc["score"] > 0) | (df_soc["ml_anomaly"] == 1)).astype(int)
    alertes = df_soc[df_soc["global_alert"] == 1]

    resultats_dict = alertes.to_dict(orient="records")
    
    # 5. Structure finale du payload de l'API
    payload = {
        "status": "success",
        "total_logs_analyses": len(df_soc),
        "total_alertes": len(alertes),
        "data": resultats_dict
    }
    
    return payload
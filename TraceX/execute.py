from features import build_features
from parsing import load_logs
from model import predict_ensemble, scale_features
from Soc.soc import analyze_logs
import pandas as pd
# from Soc.soc import df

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

filepath = r"C:\Users\PC\Desktop\CyberAPI\TraceX\anomaly.log" #exemple
print(f" Cauche 1 - SOC Analyse :")
df_logs=load_logs(filepath)[:100]
results = analyze_logs(df_logs)
print(f"Results SOC analyse : \n{results}")
print(f"Results SOC analyse shape : {results.shape}")
print(f" Cauche 2 - ML :")
X=build_features(df_logs).fillna(0)
print(f"Features shape : {X.shape}")
print(f"Features columns : {X.columns.tolist()}")
X_scaled=scale_features(X).fillna(0)
scores, predictions = predict_ensemble(X_scaled.values)
# df_log_ml = pd.DataFrame({
#     "soc_ana"
#     "ml_score": scores,
#     "ml_anomaly": predictions

print(f"Scores : {scores}")
print(f"Predictions : {predictions}")



# score,pred=predict_ensemble(scale_features(X))
# print(f"Scores : {score[:10]}")
# print(f"Prédictions : {pred[:10]}")








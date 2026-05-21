from features import build_features
from parsing import load_logs
from model import predict_ensemble, scale_features
from Soc.soc import analyze_logs
import pandas as pd
import json
from llm import UseLLM

FICHIER_SORTIE_JSON="api_response.json"


filepath = r"C:\Users\PC\Desktop\CyberAPI\TraceX\anomaly.log" #exemple
# filepath = r"C:\Users\PC\Desktop\CyberAPI\TraceX\test.log"
# print(f" Cauche 1 - SOC Analyse :")
df_logs=load_logs(filepath)[:100]
results = analyze_logs(df_logs)
print (results)
payload_soc={
    "status": "success" if len(results) > 0 else "api request failed",
    "total_logs_analyses": len(results),
    "total_alertes": len(results),
    "data": results.to_dict(orient="records") if isinstance(results, pd.DataFrame) else []
}
reponse_soc_json = json.dumps(payload_soc, indent=4)
print(reponse_soc_json)


#? cauche 2 - ML :

print(f" Cauche 2 - ML :")
X=build_features(df_logs).fillna(0)
print(f"Features shape : {X.shape}")
print(f"Features columns : {X.columns.tolist()}")
X_scaled=scale_features(X).fillna(0)
scores, predictions = predict_ensemble(X_scaled.values)
print(f"Scores : {scores}")
print(f"Predictions : {predictions}")
print("-- test ---")
X["anomaly_score"] = scores
X["prediction"] = predictions
df_anomalies = X[X["prediction"] == 1]
payload_ml = {
    "status": "success" if not df_anomalies.empty else "no anomalies detected",
    "total_logs_analyses": len(X),
    "total_alertes": len(df_anomalies),
    "data": df_anomalies.to_dict(orient="records")
}
json_output = json.dumps(payload_ml, indent=4)
print(json_output)


payload_global = {
    "couche_soc": payload_soc, # Les alertes XSS, LFI...
    "couche_ml": payload_ml    # Les anomalies d'Isolation Forest
}
print(UseLLM(payload_global))


# score,pred=predict_ensemble(scale_features(X))
# print(f"Scores : {score[:10]}")
# print(f"Prédictions : {pred[:10]}")








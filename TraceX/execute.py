from features import build_features
from parsing import load_logs
from model import predict_ensemble, scale_features


filepath = r"C:\Users\PC\Desktop\CyberAPI\TraceX\test.log" #exemple
df_logs=load_logs(filepath)[:100]
X=build_features(df_logs).fillna(0)
print(f"Features shape : {X.shape}")
print(f"Features columns : {X.columns.tolist()}")
X_scaled=scale_features(X).fillna(0)
scores, predictions = predict_ensemble(X_scaled)
print(f"Scores : {scores}")
print(f"Predictions : {predictions}")
# score,pred=predict_ensemble(scale_features(X))
# print(f"Scores : {score[:10]}")
# print(f"Prédictions : {pred[:10]}")








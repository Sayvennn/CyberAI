import joblib
import numpy as np

model_path= r"C:\Users\PC\Desktop\CyberAPI\TraceX\isolation_forest_model.pkl"
def scale_features(X):
    # Normalisation : (x - mean) / std
    # Permet de mettre toutes les features sur la même échelle
    # Important pour les modèles basés sur la distance (ex: Isolation Forest)
    means = X.mean(axis=0)
    stds  = X.std(axis=0) + 1e-6  # éviter division par zéro
    X_scaled = (X - means) / stds
    return X_scaled

def predict_ensemble(X_scaled, chunk_size=100_000):
    models=joblib.load(model_path)  # liste de modèles
    """
    Score final = moyenne des scores de tous les modèles
    Plus robuste qu'un seul modèle
    """
    n = len(X_scaled)
    # Matrice : n_lignes × n_modèles
    all_scores = np.zeros((n, len(models)), dtype=np.float32)

    for j, m in enumerate(models):
        print(f"  Modèle {j+1}/{len(models)}...", end="\r")
        for start in range(0, n, chunk_size):
            end = min(start + chunk_size, n)
            all_scores[start:end, j] = m.decision_function(
                X_scaled[start:end]
            )

    # Moyenne des scores de tous les modèles
    final_scores = all_scores.mean(axis=1)

    # Prédiction : anomalie si score < threshold
    threshold    = np.percentile(final_scores, 1)  # 1% des plus bas = anomalies
    predictions  = (final_scores < threshold).astype(np.int8)

    print(f"\n  Threshold : {threshold:.4f}")
    return final_scores, predictions




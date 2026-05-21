from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import pandas as pd
import json
import tempfile
import os
import shutil

from features import build_features
from parsing import load_logs
from model import predict_ensemble, scale_features
from Soc.soc import analyze_logs
from llm import UseLLM

app = FastAPI(
    title="CyberAPI - Log Analyzer",
    description="API d'analyse de logs en 3 couches : SOC, ML (Isolation Forest) et interprétation LLM",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    return {"message": "CyberAPI is running", "docs": "/docs"}


@app.post("/analyze", summary="Analyser un fichier de logs")
async def analyze(file: UploadFile = File(..., description="Fichier .log à analyser")):
    """
    Upload un fichier de logs et reçoit une analyse complète :
    - **Couche 1 - SOC** : détection de patterns (XSS, LFI, SQLi, etc.)
    - **Couche 2 - ML** : détection d'anomalies via Isolation Forest
    - **Interprétation LLM** : synthèse intelligente des résultats
    """

    # Vérification extension
    if not file.filename.endswith(".log"):
        raise HTTPException(status_code=400, detail="Seuls les fichiers .log sont acceptés.")

    # Sauvegarde temporaire du fichier uploadé
    with tempfile.NamedTemporaryFile(delete=False, suffix=".log") as tmp:
        shutil.copyfileobj(file.file, tmp)
        tmp_path = tmp.name

    try:
        # ── Chargement ──────────────────────────────────────────────
        df_logs = load_logs(tmp_path)[:100]
        if df_logs.empty:
            raise HTTPException(status_code=422, detail="Le fichier de logs est vide ou non parsable.")

        # ── Couche 1 : SOC ──────────────────────────────────────────
        results_soc = analyze_logs(df_logs)
        payload_soc = {
            "status": "success" if len(results_soc) > 0 else "no_alerts",
            "total_logs_analyses": len(df_logs),
            "total_alertes": len(results_soc),
            "data": (
                results_soc.to_dict(orient="records")
                if isinstance(results_soc, pd.DataFrame)
                else []
            ),
        }

        # ── Couche 2 : ML ───────────────────────────────────────────
        X = build_features(df_logs).fillna(0)
        X_scaled = scale_features(X).fillna(0)
        scores, predictions = predict_ensemble(X_scaled.values)

        X["anomaly_score"] = scores
        X["prediction"] = predictions
        df_anomalies = X[X["prediction"] == 1]

        payload_ml = {
            "status": "success" if not df_anomalies.empty else "no_anomalies_detected",
            "total_logs_analyses": len(X),
            "total_alertes": len(df_anomalies),
            "data": df_anomalies.to_dict(orient="records"),
        }

        # ── Couche 3 : LLM ──────────────────────────────────────────
        payload_global = {
            "couche_soc": payload_soc,
            "couche_ml": payload_ml,
        }
        interpretation = UseLLM(payload_global)

        # ── Réponse finale ──────────────────────────────────────────
        return JSONResponse(content={
            "filename": file.filename,
            "couche_soc": payload_soc,
            "couche_ml": payload_ml,
            "interpretation_llm": interpretation,
        })

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Erreur lors de l'analyse : {str(e)}")
    finally:
        os.unlink(tmp_path)
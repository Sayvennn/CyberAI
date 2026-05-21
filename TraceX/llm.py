from cerebras.cloud.sdk import Cerebras
import json


client = Cerebras(
      api_key="csk-cd4pmmryn42npynmy3v6vvy8t6e6kpvkmntxw58hknrfyx3d"
  )
def UseLLM(payload_ml):
  payload_ml_string = json.dumps(payload_ml, indent=4)
  completion = client.chat.completions.create(
    messages=[
      {
        "role": "system",
        "content": (
        "Tu es un expert en Cybersécurité et un Analyste SOC Senior. "
        "Ton rôle est d'analyser les alertes issues d'un modèle de Machine Learning (CyberAPI). "
        "Pour chaque anomalie détectée (prediction = 1), tu dois : \n"
        "0. Identifier la nature de l'anomalie (Nom de l'attaque de chaque anomalie).\n"
        "1. Expliquer brièvement la menace potentielle selon les features fournies.\n"
        "2. Évaluer le niveau de criticité (Faible, Moyen, Élevé, Critique) basé sur le score.\n"
        "3. Recommander 3 actions immédiates pour l'équipe de réponse aux incidents."
        )
      },
      {
        "role": "user",
        "content": f"Voici les alertes d'anomalies détectées par la couche ML. Peux-tu les interpréter ?\n\n{payload_ml_string}"
      }
      ],
    model="llama3.1-8b",
    max_completion_tokens=1024,
    temperature=0.2,
    top_p=1,
    stream=False
    )
  return completion.choices[0].message.content

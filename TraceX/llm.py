import os
from cerebras.cloud.sdk import Cerebras

client = Cerebras(
      api_key="csk-cd4pmmryn42npynmy3v6vvy8t6e6kpvkmntxw58hknrfyx3d"
  )

completion = client.chat.completions.create(
      messages=[{"role":"user","content":"Why is fast inference important?"}],
      model="llama3.1-8b",
      max_completion_tokens=1024,
      temperature=0.2,
      top_p=1,
      stream=False
  )

print(completion.choices[0].message.content)
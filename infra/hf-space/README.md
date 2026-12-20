---
title: KavachSetu Qwen2.5-1.5B Inference
emoji: 🛡️
colorFrom: blue
colorTo: slate
sdk: docker
app_port: 7860
pinned: false
---

# KavachSetu — Optional Hugging Face Space (`Qwen/Qwen2.5-1.5B-Instruct`)

Private-token-protected OpenAI-compatible inference server for **KavachSetu Synthetic Demo remarks only**.

> **Safety boundary:** Do **not** send real bank data, confidential evidence, credentials, or personal information to a free public Hugging Face Space. KavachSetu enforces `org.data_mode == "SYNTHETIC"` in `backend/app/api/intelligence.py` before calling this provider.

## Deploy on Hugging Face Spaces (Free CPU Basic)

1. Create a new Space at https://huggingface.co/new-space
   - **SDK:** `Docker` (`Blank`)
   - **Hardware:** `CPU basic` (free)
   - **Visibility:** `Private` (recommended) or `Public` (every API endpoint still requires `Authorization: Bearer <MODEL_API_TOKEN>`)
2. Upload the 4 files from `infra/hf-space/`: `README.md`, `Dockerfile`, `requirements.txt`, `app.py`.
3. In **Space Settings → Variables and secrets**, add a **Secret**:
   - **`MODEL_API_TOKEN`**: a random secret of **16+ characters** (e.g. `openssl rand -hex 24`).
   *(Do not commit this token to Git or paste it in chat.)*
4. Wait for the Space to build and show **Running**. Its endpoint URL is:
   `https://<your-hf-username>-<space-name>.hf.space`
5. In **Render (`kavachsetu-demo`) → Environment**, set:
   - `KAV_MODEL_PROVIDER` = `hf_space`
   - `KAV_REMOTE_MODEL_URL` = `https://<your-hf-username>-<space-name>.hf.space`
   - `KAV_REMOTE_MODEL_TOKEN` = *(the same `MODEL_API_TOKEN`)*
   - `KAV_REMOTE_MODEL_NAME` = `Qwen/Qwen2.5-1.5B-Instruct`
   - `KAV_MODEL_TIMEOUT_SECONDS` = `120` *(optional; CPU cold inference takes ~10–30 s)*
6. Save and redeploy Render. KavachSetu verifies every model reply with its strict JSON + fact-checking guard and falls back to the deterministic template automatically if the Space is sleeping or rejects a draft.

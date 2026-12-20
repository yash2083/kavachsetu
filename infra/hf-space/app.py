"""Minimal Bearer-authenticated inference server for Qwen/Qwen2.5-1.5B-Instruct on HF Spaces."""

import hmac
import json
import os
import threading
import time
from typing import Any

import torch
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from transformers import AutoModelForCausalLM, AutoTokenizer

MODEL_ID = os.environ.get("MODEL_ID", "Qwen/Qwen2.5-1.5B-Instruct")
API_TOKEN = os.environ.get("MODEL_API_TOKEN", "")
if len(API_TOKEN) < 16:
    raise RuntimeError("Set MODEL_API_TOKEN (16+ characters) as a Space secret before starting.")

app = FastAPI(title="KavachSetu HF Space Inference", docs_url=None, redoc_url=None, openapi_url=None)
_lock = threading.Lock()
_tokenizer: Any = None
_model: Any = None


def _require_token(authorization: str = Header(default="")) -> None:
    expected = f"Bearer {API_TOKEN}"
    if not hmac.compare_digest(authorization, expected):
        raise HTTPException(status_code=401, detail="Unauthorized")


def _load() -> tuple[Any, Any]:
    global _tokenizer, _model
    if _model is None:
        _tokenizer = AutoTokenizer.from_pretrained(MODEL_ID)
        _model = AutoModelForCausalLM.from_pretrained(
            MODEL_ID,
            torch_dtype=torch.float32,
            low_cpu_mem_usage=True,
        )
        _model.eval()
    return _tokenizer, _model


@app.on_event("startup")
def _warmup() -> None:
    _load()


@app.get("/health", dependencies=[Depends(_require_token)])
def health() -> dict[str, str]:
    return {"status": "ok", "model": MODEL_ID}


class Message(BaseModel):
    role: str = Field(pattern="^(system|user|assistant)$")
    content: str = Field(min_length=1, max_length=8000)


class ChatRequest(BaseModel):
    model: str = ""
    messages: list[Message] = Field(min_length=1, max_length=6)
    max_tokens: int = Field(400, ge=16, le=400)
    temperature: float = Field(0.0, ge=0.0, le=1.0)
    stream: bool = False
    response_format: dict[str, Any] | None = None


@app.post("/v1/chat/completions", dependencies=[Depends(_require_token)])
def chat(req: ChatRequest) -> dict[str, Any]:
    if req.stream:
        raise HTTPException(status_code=400, detail="Streaming is not supported")
    msgs = [{"role": m.role, "content": m.content} for m in req.messages]
    if req.response_format and req.response_format.get("schema"):
        schema_note = "\n\nRespond with a single JSON object matching this schema:\n" + json.dumps(
            req.response_format["schema"]
        )
        msgs[-1]["content"] += schema_note
    started = time.perf_counter()
    with _lock:
        tokenizer, model = _load()
        prompt = tokenizer.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        inputs = tokenizer(prompt, return_tensors="pt", truncation=True, max_length=3584)
        with torch.no_grad():
            output = model.generate(
                **inputs,
                max_new_tokens=req.max_tokens,
                do_sample=False,
                pad_token_id=tokenizer.eos_token_id,
            )
        new_tokens = output[0][inputs["input_ids"].shape[1] :]
        text = tokenizer.decode(new_tokens, skip_special_tokens=True).strip()
    elapsed = max(time.perf_counter() - started, 1e-6)
    count = int(new_tokens.shape[0])
    return {
        "id": "chatcmpl-hf-space",
        "object": "chat.completion",
        "model": MODEL_ID,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
        "usage": {"completion_tokens": count},
        "timings": {"predicted_per_second": round(count / elapsed, 2)},
    }

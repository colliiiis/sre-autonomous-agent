from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    mcp_backend_mode: Literal["live", "hybrid", "mock"] = "mock"
    triage_service_url: str = "http://127.0.0.1:8000/triage"
    rag_service_url: str = "http://127.0.0.1:8001/ask"

    enable_llm_rewriter: bool = False
    llm_api_key: str = "ollama"
    llm_base_url: str = "http://localhost:11434/v1"
    llm_model: str = "qwen2.5:1.5b"

    sqlite_db_path: str = "sre_checkpoints.sqlite"
    max_doc_rewrites: int = 2
    max_remediation_rewrites: int = 1
    min_rag_score: float = 0.02


settings = Settings()

"""Bundled model catalog from pinned Pi 0.85.1's builtinProviders()."""

from __future__ import annotations

import base64
import json
import zlib
from functools import cache

PI_PINNED_CATALOG_VERSION = "0.85.1"
PI_BUILTIN_MODEL_DATA_GENERATED_AT = 1788609536761

# Authentication resolvers in the pinned pi-ai dist/providers modules. Every variable
# in one group must be present. Stored credentials and Vertex ADC are unverified.
PI_PROVIDER_ENV_AUTH_GROUPS: dict[str, tuple[tuple[str, ...], ...]] = {
    "amazon-bedrock": (
        ("AWS_BEARER_TOKEN_BEDROCK",),
        ("AWS_PROFILE",),
        ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"),
        ("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",),
        ("AWS_CONTAINER_CREDENTIALS_FULL_URI",),
        ("AWS_WEB_IDENTITY_TOKEN_FILE",),
    ),
    "ant-ling": (("ANT_LING_API_KEY",),),
    "anthropic": (("ANTHROPIC_AUTH_TOKEN",), ("ANTHROPIC_OAUTH_TOKEN",), ("ANTHROPIC_API_KEY",)),
    "azure-openai-responses": (("AZURE_OPENAI_API_KEY",),),
    "baseten": (("BASETEN_API_KEY",),),
    "cerebras": (("CEREBRAS_API_KEY",),),
    "cloudflare-ai-gateway": (
        ("CLOUDFLARE_API_KEY", "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_GATEWAY_ID"),
    ),
    "cloudflare-workers-ai": (("CLOUDFLARE_API_KEY", "CLOUDFLARE_ACCOUNT_ID"),),
    "deepseek": (("DEEPSEEK_API_KEY",),),
    "fireworks": (("FIREWORKS_API_KEY",),),
    "github-copilot": (("COPILOT_GITHUB_TOKEN",),),
    "google": (("GEMINI_API_KEY",),),
    "google-vertex": (("GOOGLE_CLOUD_API_KEY",),),
    "groq": (("GROQ_API_KEY",),),
    "huggingface": (("HF_TOKEN",),),
    "kimi-coding": (("KIMI_API_KEY",),),
    "minimax": (("MINIMAX_API_KEY",),),
    "minimax-cn": (("MINIMAX_CN_API_KEY",),),
    "mistral": (("MISTRAL_API_KEY",),),
    "moonshotai": (("MOONSHOT_API_KEY",),),
    "moonshotai-cn": (("MOONSHOT_API_KEY",),),
    "nvidia": (("NVIDIA_API_KEY",),),
    "openai": (("OPENAI_API_KEY",),),
    "openai-codex": (),
    "opencode": (("OPENCODE_API_KEY",),),
    "opencode-go": (("OPENCODE_API_KEY",),),
    "openrouter": (("OPENROUTER_API_KEY",),),
    "qwen-token-plan": (("QWEN_TOKEN_PLAN_API_KEY",),),
    "qwen-token-plan-cn": (("QWEN_TOKEN_PLAN_CN_API_KEY",),),
    "qwen-token-plan-individual": (("QWEN_TOKEN_PLAN_API_KEY",),),
    "radius": (("RADIUS_API_KEY",),),
    "together": (("TOGETHER_API_KEY",),),
    "vercel-ai-gateway": (("AI_GATEWAY_API_KEY",),),
    "xai": (("XAI_API_KEY",),),
    "xiaomi": (("XIAOMI_API_KEY",),),
    "xiaomi-token-plan-ams": (("XIAOMI_TOKEN_PLAN_AMS_API_KEY",),),
    "xiaomi-token-plan-cn": (("XIAOMI_TOKEN_PLAN_CN_API_KEY",),),
    "xiaomi-token-plan-sgp": (("XIAOMI_TOKEN_PLAN_SGP_API_KEY",),),
    "zai": (("ZAI_API_KEY",),),
    "zai-coding-cn": (("ZAI_CODING_CN_API_KEY",),),
}

_CATALOG_B64 = (
    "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"
)


@cache
def _raw_catalog() -> dict[str, tuple[str, list[tuple[str, str | None, str | None, str]]]]:
    return json.loads(zlib.decompress(base64.b64decode(_CATALOG_B64)).decode("utf-8"))


@cache
def bundled_default_urls() -> dict[str, str]:
    return {provider: entry[0] for provider, entry in _raw_catalog().items()}


@cache
def bundled_model_details(provider: str) -> tuple[tuple[str, str, str, str], ...]:
    """Return model ID, name, URL, and API in Pi's built-in provider order."""
    entry = _raw_catalog().get(provider)
    if entry is None:
        return ()
    default_url, rows = entry
    return tuple(
        (model_id, name or model_id, url if url is not None else default_url, api)
        for model_id, name, url, api in rows
    )


@cache
def bundled_provider_models(provider: str) -> tuple[tuple[str, str, str], ...]:
    return tuple(
        (model_id, name, url) for model_id, name, url, _ in bundled_model_details(provider)
    )


@cache
def bundled_provider_ids() -> frozenset[str]:
    return frozenset(_raw_catalog())


def bundled_base_urls(provider: str) -> tuple[str, ...]:
    models = bundled_provider_models(provider)
    if not models:
        return ()
    return tuple(dict.fromkeys(url for _, _, url in models if url))

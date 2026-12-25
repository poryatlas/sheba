"""Bundled model catalog from pinned Pi 1.10.0's builtinProviders()."""

from __future__ import annotations

import base64
import json
import zlib
from functools import cache

PI_PINNED_CATALOG_VERSION = "1.10.0"
PI_BUILTIN_MODEL_DATA_GENERATED_AT = 1797028311017
PI_NPM_BUILTIN_MODEL_DATA_GENERATED_AT = 1797026730887
PI_DEFAULT_RADIUS_GATEWAY = "https://radius.pi.dev"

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
    "azure": (("AZURE_OPENAI_API_KEY",),),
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
    "google-ai-ultra": (),
    "google-vertex": (("GOOGLE_CLOUD_API_KEY",),),
    "groq": (("GROQ_API_KEY",),),
    "huggingface": (("HF_TOKEN",),),
    "kimi-coding": (("KIMI_API_KEY",),),
    "meta": (("META_API_KEY",),),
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
    "qwen-token-plan": (("QWEN_TOKEN_PLAN_TEAM_API_KEY",), ("QWEN_TOKEN_PLAN_API_KEY",)),
    "qwen-token-plan-cn": (("QWEN_TOKEN_PLAN_TEAM_CN_API_KEY",), ("QWEN_TOKEN_PLAN_CN_API_KEY",)),
    "qwen-token-plan-individual": (
        ("QWEN_TOKEN_PLAN_INDIVIDUAL_API_KEY",),
        ("QWEN_TOKEN_PLAN_API_KEY",),
    ),
    "qwen-token-plan-individual-cn": (
        ("QWEN_TOKEN_PLAN_INDIVIDUAL_CN_API_KEY",),
        ("QWEN_TOKEN_PLAN_CN_API_KEY",),
    ),
    "typesafe": (("TYPESAFE_API_KEY",),),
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

# Chat inventory from the standalone runtime, in provider and model order.
_CATALOG_B64 = (
    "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"
)


# Chat models from the default Radius provider in Pi 1.10.0.
_RADIUS_CHAT_MODELS = (
    ("claude-fable-5", "Claude Fable 5"),
    ("claude-fable-5-1", "Claude Fable 5.1"),
    ("claude-fable-5-2", "Claude Fable 5.2"),
    ("claude-haiku-4-5", "Claude Haiku 4.5"),
    ("claude-haiku-5-5", "Claude Haiku 5.5"),
    ("claude-opus-4-8", "Claude Opus 4.8"),
    ("claude-opus-5", "Claude Opus 5"),
    ("claude-opus-5-5", "Claude Opus 5.5"),
    ("claude-sonnet-5", "Claude Sonnet 5"),
    ("claude-sonnet-5-5", "Claude Sonnet 5.5"),
    ("deepseek-v4.1-flash", "DeepSeek V4.1 Flash"),
    ("gemini-3.8-flash", "Gemini 3.8 Flash"),
    ("gemini-4-carbon", "Gemini 4 Carbon"),
    ("gemini-4-hydrogen", "Gemini 4 Hydrogen"),
    ("gemini-4-neon", "Gemini 4 Neon"),
    ("gemini-4-neon-fast", "Gemini 4 Neon Fast"),
    ("glm-5.3", "GLM-5.3"),
    ("glm-5.3-flash", "GLM-5.3 Flash"),
    ("glm-5.4", "GLM-5.4"),
    ("gpt-5.6-luna", "GPT 5.6 Luna"),
    ("gpt-5.6-sol", "GPT 5.6 Sol"),
    ("gpt-5.6-terra", "GPT 5.6 Terra"),
    ("gpt-6-astra", "GPT 6 Astra"),
    ("gpt-6-luna", "GPT 6 Luna"),
    ("gpt-6-sol", "GPT 6 Sol"),
    ("gpt-6.1-sol", "GPT 6.1 Sol"),
    ("gpt-6.1-terra", "GPT 6.1 Terra"),
    ("gpt-6.2-astra", "GPT 6.2 Astra"),
    ("gpt-6.2-sol", "GPT 6.2 Sol"),
    ("grok-4.7", "Grok 4.7"),
    ("kimi-k3", "Kimi K3"),
    ("kimi-k3.1-pro", "Kimi K3.1 Pro"),
    ("minimax-m3", "MiniMax M3"),
    ("minimax-m3.1-flash", "MiniMax M3.1 Flash"),
    ("mistral-large-4", "Mistral Large 4"),
    ("recursive/flint", "Flint (free, trains on data)"),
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
    if provider == "radius":
        return tuple(
            (model_id, name, f"{PI_DEFAULT_RADIUS_GATEWAY}/v1", "pi-messages")
            for model_id, name in _RADIUS_CHAT_MODELS
        )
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


def is_bundled_model_id(provider: str | None, model: str | None) -> bool:
    return (
        provider is not None
        and model is not None
        and any(model == row[0] for row in bundled_model_details(provider.lower()))
    )

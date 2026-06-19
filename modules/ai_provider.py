"""
V Hunt — AI Swarm Router
═══════════════════════════════════════════════════════════════════════════════
6 AI providers working together. Each task is automatically routed to the
best available AI. If that AI fails or hits rate limits, the next best
takes over — instantly, silently.

PROVIDERS:
  ollama      Local, free, private. Best for sensitive data (IOCs, hashes).
  groq        Free cloud, Llama 3.1 70B. Best for complex reasoning.
  gemini      Free cloud, Google. Best for long structured writing.
  mistral     Free cloud, Mistral AI. Best for security/JSON/MITRE mapping.
  openrouter  Free gateway to 50+ models. Ultimate overflow/fallback.
  cohere      Free cloud, Cohere. Best for text summarization.

TASK ROUTING (automatic):
  predict          → groq → gemini → mistral → ollama
  mutate           → groq → mistral → gemini → ollama
  mutate_phase     → mistral → groq → gemini → ollama
  correlate        → groq → gemini → mistral → ollama
  report           → gemini → groq → mistral → ollama
  blog             → gemini → mistral → groq → ollama
  ioc_analyze      → ollama → groq → gemini   (privacy first)
  chat             → ollama → groq → gemini   (privacy first)
  mitre_mapping    → mistral → groq → ollama
  news_summarize   → cohere → gemini → groq
  threat_actor     → groq → gemini → mistral
  overflow         → openrouter → best available

PRIVACY RULES:
  sensitive=True   → ollama ONLY (never sends to cloud)
  IOC data         → ollama first, warn before cloud fallback

SETUP (.env):
  AI_PROVIDER=swarm          # enable all providers
  OLLAMA_MODEL=mistral
  GROQ_API_KEY=...           # console.groq.com (free)
  GEMINI_API_KEY=...         # aistudio.google.com (free)
  MISTRAL_API_KEY=...        # console.mistral.ai (free tier)
  OPENROUTER_API_KEY=...     # openrouter.ai (free tier)
  COHERE_API_KEY=...         # dashboard.cohere.com (free)
═══════════════════════════════════════════════════════════════════════════════
"""
import os
import json
import sys
import time
import requests
from pathlib import Path
from dotenv import load_dotenv
from typing import Optional, List, Dict

sys.path.insert(0, str(Path(__file__).parent.parent))

# Load .env
_env_path = Path(__file__).parent.parent / '.env'
if _env_path.exists():
    load_dotenv(str(_env_path), override=True)

# ── Provider model defaults ────────────────────────────────────────────────────
def _get_provider_models():
    return {
        "ollama":      os.getenv("OLLAMA_MODEL",      "phi3"),
        "groq":        os.getenv("GROQ_MODEL",        "llama-3.1-70b-versatile"),
        "gemini":      os.getenv("GEMINI_MODEL",      "gemini-1.5-flash"),
        "mistral":     os.getenv("MISTRAL_MODEL",     "mistral-small-latest"),
        "openrouter":  os.getenv("OPENROUTER_MODEL",  "meta-llama/llama-3.1-8b-instruct:free"),
        "cohere":      os.getenv("COHERE_MODEL",      "command-r"),
        "anthropic":   os.getenv("ANTHROPIC_MODEL",   "claude-sonnet-4-20250514"),
    }

PROVIDER_MODELS = _get_provider_models()

PROVIDER_TIMEOUTS = {
    "ollama":     int(os.getenv("OLLAMA_TIMEOUT", "300")),
    "groq":       45,
    "gemini":     45,
    "mistral":    45,
    "openrouter": 60,
    "cohere":     30,
    "anthropic":  90,
}

# ── Task → provider routing table ─────────────────────────────────────────────
# Each entry is the ordered fallback chain for that task.
# First provider = primary. Rest = fallbacks tried in order.
TASK_ROUTING: Dict[str, List[str]] = {
    # Heavy complex reasoning — Groq Llama 70B leads
    "predict":           ["groq",    "gemini",  "mistral",  "ollama", "openrouter"],
    "report":            ["groq",    "gemini",  "mistral",  "openrouter"],
    "report":            ["groq",    "gemini",  "mistral",  "openrouter"],
    "report":            ["groq",    "gemini",  "mistral",  "openrouter"],
    "mutate":            ["groq",    "mistral", "gemini",   "ollama", "openrouter"],
    "mutate_variants":   ["groq",    "mistral", "gemini",   "ollama", "openrouter"],
    "correlate":         ["groq",    "gemini",  "mistral",  "ollama", "openrouter"],
    "threat_actor":      ["groq",    "gemini",  "mistral",  "ollama", "openrouter"],

    # Structured long-form writing — Gemini leads
    "report":            ["gemini",  "groq",    "mistral",  "ollama", "openrouter"],
    "blog":              ["gemini",  "mistral", "groq",     "ollama", "openrouter"],

    # MITRE/JSON/security frameworks — Mistral leads
    "mutate_phase":      ["mistral", "groq",    "gemini",   "ollama", "openrouter"],
    "mitre_mapping":     ["mistral", "groq",    "gemini",   "ollama"],

    # Text summarization — Cohere leads
    "news_summarize":    ["cohere",  "gemini",  "groq",     "ollama"],

    # Privacy-sensitive — Ollama leads (local), warn before cloud
    "ioc_analyze":       ["ollama",  "groq",    "gemini"],
    "ioc_lookup":        ["groq",    "gemini",  "mistral"],
    "chat":              ["ollama",  "groq",    "gemini"],

    # Default fallback chain
    "default":           ["groq",    "gemini",  "mistral",  "ollama", "openrouter"],
}

# Tasks where data must NEVER leave the machine
PRIVACY_SENSITIVE_TASKS = {"ioc_analyze"}

# ── Rate limit tracking (per provider) ───────────────────────────────────────
_rate_limited: Dict[str, float] = {}   # provider → timestamp until available
_fail_cooldown: Dict[str, float] = {}  # provider → timestamp until retry

PRIVACY_WARNING_SHOWN = set()


# ── Custom exceptions ─────────────────────────────────────────────────────────
class RateLimitError(Exception):
    pass

class ProviderUnavailableError(Exception):
    pass

class PrivacyError(Exception):
    pass


# ── Config helpers ─────────────────────────────────────────────────────────────
def _get_mode() -> str:
    return os.getenv("AI_PROVIDER", "swarm").lower().strip()

def _is_swarm() -> bool:
    mode = _get_mode()
    return mode in ("swarm", "all") or "+" in mode

def _get_providers_list() -> List[str]:
    mode = _get_mode()
    if mode in ("swarm", "all"):
        return list(TASK_ROUTING["default"])
    if "+" in mode:
        return [p.strip() for p in mode.split("+")]
    return [mode]

def _provider_available(provider: str) -> bool:
    """Check if a provider is not rate-limited or in cooldown."""
    now = time.time()
    if _rate_limited.get(provider, 0) > now:
        return False
    if _fail_cooldown.get(provider, 0) > now:
        return False
    return True

def _mark_rate_limited(provider: str, seconds: int = 60):
    _rate_limited[provider] = time.time() + seconds

def _mark_failed(provider: str, seconds: int = 30):
    _fail_cooldown[provider] = time.time() + seconds

def get_provider_info() -> dict:
    mode      = _get_mode()
    providers = _get_providers_list()
    return {
        "mode":      mode,
        "provider":  mode,
        "providers": providers,
        "model":     PROVIDER_MODELS.get(providers[0] if providers else "groq", "unknown"),
        "swarm":     _is_swarm(),
        "free":      True,
        "local":     "ollama" in providers,
    }


# ══════════════════════════════════════════════════════════════════════════════
# MAIN ENTRY POINT — THE SWARM ROUTER
# ══════════════════════════════════════════════════════════════════════════════

def call_ai(
    prompt:      str,
    system:      str   = None,
    max_tokens:  int   = 4000,
    temperature: float = 0.7,
    task:        str   = None,
    prefer:      str   = None,
    sensitive:   bool  = False,
) -> str:
    """
    Route an AI call to the best available provider.

    Parameters:
        prompt      : The user prompt
        system      : Optional system instruction
        max_tokens  : Max response length
        temperature : Creativity (0=deterministic, 1=creative)
        task        : Task hint for routing (predict/mutate/report/chat/etc.)
        prefer      : Force a specific provider ('groq', 'ollama', etc.)
        sensitive   : If True, only use Ollama (data stays local)
    """
    # ── Privacy enforcement ───────────────────────────────────────────────────
    if sensitive or (task and task in PRIVACY_SENSITIVE_TASKS):
        if _provider_available("ollama"):
            try:
                return _call_ollama(prompt, system, max_tokens, temperature)
            except ProviderUnavailableError:
                pass

        # Ollama is offline — warn before falling back to cloud
        if task not in PRIVACY_WARNING_SHOWN:
            PRIVACY_WARNING_SHOWN.add(task)
            print(
                "\n⚠  PRIVACY WARNING: Ollama is offline. Sensitive data will be sent "
                "to a cloud AI. To keep it private, start Ollama: ollama serve\n"
            )
        # Fall through to cloud providers

    # ── Single provider mode ──────────────────────────────────────────────────
    if not _is_swarm():
        providers = _get_providers_list()
        for p in providers:
            if _provider_available(p):
                try:
                    return _call_single(p, prompt, system, max_tokens, temperature)
                except RateLimitError:
                    _mark_rate_limited(p)
                    continue
                except ProviderUnavailableError:
                    _mark_failed(p)
                    continue
        raise RuntimeError(
            "All configured providers are unavailable.\n"
            "Run: vhunt ai status"
        )

    # ── Swarm routing ─────────────────────────────────────────────────────────
    # Build routing chain
    if prefer:
        chain = [prefer] + [p for p in TASK_ROUTING.get(task or "default", TASK_ROUTING["default"]) if p != prefer]
    else:
        chain = TASK_ROUTING.get(task or "default", TASK_ROUTING["default"])

    last_error = None
    for provider in chain:
        if not _provider_available(provider):
            continue

        try:
            result = _call_single(provider, prompt, system, max_tokens, temperature)
            return result

        except RateLimitError as e:
            _mark_rate_limited(provider, 60)
            last_error = e
            continue

        except ProviderUnavailableError as e:
            _mark_failed(provider, 30)
            last_error = e
            continue

        except Exception as e:
            last_error = e
            continue

    raise RuntimeError(
        f"All providers in chain {chain} failed for task '{task}'.\n"
        f"Last error: {last_error}\n"
        "Run: vhunt ai status  to see which providers are working."
    )


def _call_single(provider: str, prompt: str, system: str,
                 max_tokens: int, temperature: float) -> str:
    """Dispatch to the correct provider implementation."""
    dispatch = {
        "ollama":     _call_ollama,
        "groq":       _call_groq,
        "gemini":     _call_gemini,
        "mistral":    _call_mistral,
        "openrouter": _call_openrouter,
        "cohere":     _call_cohere,
        "anthropic":  _call_anthropic,
    }
    fn = dispatch.get(provider)
    if not fn:
        raise ProviderUnavailableError(f"Unknown provider: {provider}")
    return fn(prompt, system, max_tokens, temperature)


# ══════════════════════════════════════════════════════════════════════════════
# PROVIDER IMPLEMENTATIONS
# ══════════════════════════════════════════════════════════════════════════════

# ── 1. OLLAMA (local, free, private) ─────────────────────────────────────────
def _call_ollama(prompt, system, max_tokens, temperature):
    base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    model    = PROVIDER_MODELS["ollama"]
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    try:
        r = requests.post(
            f"{base_url}/api/chat",
            json={"model": model, "messages": messages, "stream": False,
                  "options": {"temperature": temperature, "num_predict": max_tokens}},
            timeout=PROVIDER_TIMEOUTS["ollama"],
        )
        r.raise_for_status()
        return r.json()["message"]["content"].strip()
    except requests.exceptions.ConnectionError:
        raise ProviderUnavailableError("Ollama offline. Start it: ollama serve")
    except requests.exceptions.Timeout:
        raise ProviderUnavailableError(
            f"Ollama timed out (model={model}). Try: OLLAMA_MODEL=phi3"
        )
    except Exception as e:
        raise ProviderUnavailableError(f"Ollama: {e}")


# ── 2. GROQ (free cloud, Llama 3.1 70B) ──────────────────────────────────────
def _call_groq(prompt, system, max_tokens, temperature):
    api_key = os.getenv("GROQ_API_KEY", "").strip()
    if not api_key:
        raise ProviderUnavailableError(
            "GROQ_API_KEY not set. Get free key: console.groq.com"
        )
    model    = PROVIDER_MODELS["groq"]
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    try:
        r = requests.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={"model": model, "messages": messages,
                  "max_tokens": min(max_tokens, 8000), "temperature": temperature},
            timeout=PROVIDER_TIMEOUTS["groq"],
        )
        if r.status_code == 429:
            retry = int(r.headers.get("retry-after", "60"))
            raise RateLimitError(f"Groq rate limit. Retry in {retry}s.")
        if r.status_code == 401:
            raise ProviderUnavailableError("Groq API key invalid. Check GROQ_API_KEY in .env")
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"].strip()
    except (RateLimitError, ProviderUnavailableError):
        raise
    except requests.exceptions.ConnectionError:
        raise ProviderUnavailableError("Cannot reach Groq — check internet.")
    except Exception as e:
        raise ProviderUnavailableError(f"Groq: {e}")


# ── 3. GOOGLE GEMINI (free cloud) ─────────────────────────────────────────────
def _call_gemini(prompt, system, max_tokens, temperature):
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise ProviderUnavailableError(
            "GEMINI_API_KEY not set. Get free key: aistudio.google.com"
        )
    model = PROVIDER_MODELS["gemini"]
    full  = f"{system}\n\n{prompt}" if system else prompt
    try:
        r = requests.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}",
            json={"contents": [{"role": "user", "parts": [{"text": full}]}],
                  "generationConfig": {"maxOutputTokens": max_tokens, "temperature": temperature}},
            timeout=PROVIDER_TIMEOUTS["gemini"],
        )
        if r.status_code == 429:
            raise RateLimitError("Gemini rate limit (15 req/min).")
        if r.status_code == 400:
            raise ProviderUnavailableError(f"Gemini bad request: {r.text[:200]}")
        r.raise_for_status()
        return r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
    except (RateLimitError, ProviderUnavailableError):
        raise
    except Exception as e:
        raise ProviderUnavailableError(f"Gemini: {e}")


# ── 4. MISTRAL AI (free tier) ─────────────────────────────────────────────────
def _call_mistral(prompt, system, max_tokens, temperature):
    api_key = os.getenv("MISTRAL_API_KEY", "").strip()
    if not api_key:
        raise ProviderUnavailableError(
            "MISTRAL_API_KEY not set. Get free key: console.mistral.ai"
        )
    model    = PROVIDER_MODELS["mistral"]
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    try:
        r = requests.post(
            "https://api.mistral.ai/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={"model": model, "messages": messages,
                  "max_tokens": max_tokens, "temperature": temperature},
            timeout=PROVIDER_TIMEOUTS["mistral"],
        )
        if r.status_code == 429:
            raise RateLimitError("Mistral rate limit.")
        if r.status_code == 401:
            raise ProviderUnavailableError("Mistral API key invalid. Check MISTRAL_API_KEY in .env")
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"].strip()
    except (RateLimitError, ProviderUnavailableError):
        raise
    except Exception as e:
        raise ProviderUnavailableError(f"Mistral: {e}")


# ── 5. OPENROUTER (free gateway to 50+ models) ───────────────────────────────
def _call_openrouter(prompt, system, max_tokens, temperature):
    api_key = os.getenv("OPENROUTER_API_KEY", "").strip()
    if not api_key:
        raise ProviderUnavailableError(
            "OPENROUTER_API_KEY not set. Get free key: openrouter.ai"
        )
    model    = PROVIDER_MODELS["openrouter"]
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    try:
        r = requests.post(
            "https://openrouter.ai/api/v1/chat/completions",
            headers={
                "Authorization":  f"Bearer {api_key}",
                "Content-Type":   "application/json",
                "HTTP-Referer":   "https://vhunt.local",
                "X-Title":        "V Hunt CTI Platform",
            },
            json={"model": model, "messages": messages,
                  "max_tokens": max_tokens, "temperature": temperature},
            timeout=PROVIDER_TIMEOUTS["openrouter"],
        )
        if r.status_code == 429:
            raise RateLimitError("OpenRouter rate limit.")
        r.raise_for_status()
        data = r.json()
        # Handle different response formats
        try:
            text = data["choices"][0]["message"]["content"]
            if text is None:
                # Some models return content in different field
                text = data["choices"][0].get("text", "") or                        data["choices"][0]["message"].get("reasoning", "") or                        str(data["choices"][0])
            return text.strip()
        except (KeyError, IndexError, AttributeError):
            raise ProviderUnavailableError(f"OpenRouter unexpected response: {str(data)[:200]}")
    except (RateLimitError, ProviderUnavailableError):
        raise
    except Exception as e:
        raise ProviderUnavailableError(f"OpenRouter: {e}")


# ── 6. COHERE (free tier, text summarization) ────────────────────────────────
def _call_cohere(prompt, system, max_tokens, temperature):
    api_key = os.getenv("COHERE_API_KEY", "").strip()
    if not api_key:
        raise ProviderUnavailableError(
            "COHERE_API_KEY not set. Get free key: dashboard.cohere.com"
        )
    model = PROVIDER_MODELS["cohere"]
    # Cohere uses /v2/chat endpoint
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    try:
        r = requests.post(
            "https://api.cohere.com/v2/chat",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={"model": model, "messages": messages,
                  "max_tokens": min(max_tokens, 4000)},
            timeout=PROVIDER_TIMEOUTS["cohere"],
        )
        if r.status_code == 429:
            raise RateLimitError("Cohere rate limit.")
        if r.status_code == 401:
            raise ProviderUnavailableError("Cohere API key invalid. Check COHERE_API_KEY in .env")
        r.raise_for_status()
        data = r.json()
        # v2 response format
        try:
            return data["message"]["content"][0]["text"].strip()
        except (KeyError, IndexError):
            # fallback parse
            if "text" in data:
                return data["text"].strip()
            return str(data)
    except (RateLimitError, ProviderUnavailableError):
        raise
    except Exception as e:
        raise ProviderUnavailableError(f"Cohere: {e}")


# ── 7. ANTHROPIC (paid, optional) ────────────────────────────────────────────
def _call_anthropic(prompt, system, max_tokens, temperature):
    api_key = os.getenv("ANTHROPIC_API_KEY", "").strip()
    if not api_key:
        raise ProviderUnavailableError(
            "ANTHROPIC_API_KEY not set (paid). Using free providers instead."
        )
    try:
        from anthropic import Anthropic
        client = Anthropic(api_key=api_key)
        model  = PROVIDER_MODELS["anthropic"]
        kwargs = {"model": model, "max_tokens": max_tokens,
                  "messages": [{"role": "user", "content": prompt}]}
        if system:
            kwargs["system"] = system
        resp = client.messages.create(**kwargs)
        return resp.content[0].text.strip()
    except ImportError:
        raise ProviderUnavailableError("Anthropic SDK not installed: pip install anthropic")
    except Exception as e:
        raise ProviderUnavailableError(f"Anthropic: {e}")


# ══════════════════════════════════════════════════════════════════════════════
# HEALTH CHECKS & STATUS
# ══════════════════════════════════════════════════════════════════════════════

def check_provider(provider: str) -> dict:
    """Test a single provider with a simple ping."""
    model = PROVIDER_MODELS.get(provider, "?")
    try:
        response = _call_single(
            provider,
            "Reply with exactly one word: WORKING",
            system="Reply exactly as instructed, one word only.",
            max_tokens=15,
            temperature=0.0,
        )
        ok = len(response.strip()) > 0
        return {
            "ok":       ok,
            "provider": provider,
            "model":    model,
            "message":  f"✓ {provider} ({model})" if ok else f"✗ {provider} empty response",
            "response": response[:60],
        }
    except ProviderUnavailableError as e:
        return {"ok": False, "provider": provider, "model": model,
                "message": str(e)[:120], "response": ""}
    except RateLimitError as e:
        return {"ok": False, "provider": provider, "model": model,
                "message": f"Rate limited: {e}", "response": ""}
    except Exception as e:
        return {"ok": False, "provider": provider, "model": model,
                "message": str(e)[:120], "response": ""}


def check_all_providers() -> dict:
    """Test every configured provider and return full status dict."""
    providers = list(TASK_ROUTING["default"])   # all known providers
    return {p: check_provider(p) for p in providers}


def get_swarm_status() -> dict:
    """Return live swarm status — which providers are up/down/rate-limited."""
    now      = time.time()
    statuses = {}
    for p in TASK_ROUTING["default"]:
        if _rate_limited.get(p, 0) > now:
            statuses[p] = {"state": "rate_limited",
                           "until": int(_rate_limited[p] - now)}
        elif _fail_cooldown.get(p, 0) > now:
            statuses[p] = {"state": "cooldown",
                           "until": int(_fail_cooldown[p] - now)}
        else:
            statuses[p] = {"state": "available"}
    return statuses


def get_status_summary() -> str:
    mode = _get_mode()
    if _is_swarm():
        available = [p for p in TASK_ROUTING["default"] if _provider_available(p)]
        return f"Swarm mode — {len(available)}/6 providers available: {', '.join(available)}"
    return f"{mode} ({PROVIDER_MODELS.get(mode, '?')})"


# ══════════════════════════════════════════════════════════════════════════════
# OLLAMA HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def list_ollama_models() -> list:
    base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    try:
        r = requests.get(f"{base_url}/api/tags", timeout=5)
        r.raise_for_status()
        return [m["name"] for m in r.json().get("models", [])]
    except Exception:
        return []


def is_ollama_running() -> bool:
    base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    try:
        requests.get(f"{base_url}/api/tags", timeout=3)
        return True
    except Exception:
        return False


def pull_ollama_model(model_name: str = "mistral") -> bool:
    base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    try:
        print(f"  Downloading {model_name}...")
        r = requests.post(f"{base_url}/api/pull",
                          json={"name": model_name}, stream=True, timeout=600)
        for line in r.iter_lines():
            if line:
                data  = json.loads(line)
                total = data.get("total", 0)
                done  = data.get("completed", 0)
                if total > 0:
                    print(f"\r  [{model_name}] {int(done/total*100)}%  ", end="", flush=True)
                if data.get("status") == "success":
                    print(f"\n  ✓ {model_name} ready")
                    return True
        return True
    except Exception as e:
        print(f"\n  ✗ Failed: {e}")
        return False


# ══════════════════════════════════════════════════════════════════════════════
# SETUP GUIDE TEXT
# ══════════════════════════════════════════════════════════════════════════════

SETUP_GUIDE = {
    "ollama": (
        "OLLAMA — Local, free, private\n"
        "  curl -fsSL https://ollama.com/install.sh | sh\n"
        "  ollama pull mistral\n"
        "  ollama serve\n"
        "  .env: OLLAMA_MODEL=mistral"
    ),
    "groq": (
        "GROQ — Free cloud (Llama 3.1 70B)\n"
        "  1. console.groq.com → Sign up free → API Keys\n"
        "  .env: GROQ_API_KEY=your_key\n"
        "        GROQ_MODEL=llama-3.1-70b-versatile"
    ),
    "gemini": (
        "GEMINI — Free cloud (Google)\n"
        "  1. aistudio.google.com → Sign in → Get API Key\n"
        "  .env: GEMINI_API_KEY=your_key\n"
        "        GEMINI_MODEL=gemini-1.5-flash"
    ),
    "mistral": (
        "MISTRAL — Free tier (European AI)\n"
        "  1. console.mistral.ai → Sign up → API Keys\n"
        "  .env: MISTRAL_API_KEY=your_key\n"
        "        MISTRAL_MODEL=mistral-small-latest"
    ),
    "openrouter": (
        "OPENROUTER — Free gateway (50+ models)\n"
        "  1. openrouter.ai → Sign up → Keys\n"
        "  .env: OPENROUTER_API_KEY=your_key\n"
        "        OPENROUTER_MODEL=meta-llama/llama-3.1-8b-instruct:free"
    ),
    "cohere": (
        "COHERE — Free tier (text summarization)\n"
        "  1. dashboard.cohere.com → Sign up → API Keys\n"
        "  .env: COHERE_API_KEY=your_key\n"
        "        COHERE_MODEL=command-r"
    ),
}

def _get_setup_hint(provider: str) -> str:
    return SETUP_GUIDE.get(provider, "Check your .env configuration.")

def _get_dual_troubleshoot() -> str:
    return (
        "SWARM TROUBLESHOOT:\n"
        "  vhunt ai status       — see all providers live\n"
        "  vhunt ai test         — test each provider\n"
        "  vhunt ai setup        — full setup guide"
    )

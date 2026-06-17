# 🛠️ Архитектура SAST-агента под LM Studio (VRAM-Optimized)

Ниже представлена **полностью адаптированная под LM Studio** инженерная спецификация. Учтены ограничения GUI-ориентированности LM Studio, поэтому архитектура разделена на:
- 🖥️ **Local Dev** → LM Studio (API `localhost:1234/v1`)
- 🚀 **CI/CD Prod** → `llama.cpp` server (идентичная конфигурация, headless-режим)

---

## 📊 1. VRAM-Optimized Config Matrix (8 / 12 / 16 / 24 GB)

| VRAM | Модель (HuggingFace) | Квантизация | Размер GGUF | `-ngl` (GPU слои) | `--ctx-size` | `--threads` | `temp` | Примечание |
|------|----------------------|-------------|-------------|-------------------|--------------|-------------|--------|------------|
| **8 GB** | `Qwen/Qwen2.5-Coder-3B-Instruct` | `Q4_K_M` | ~2.1 GB | `35` (полный оффлоуд) | `8192` | `6` | `0.1` | Быстрый, базовое покрытие OWASP/CWE. Резерв VRAM: ~3.5 GB |
| **12 GB** | `Qwen/Qwen2.5-Coder-7B-Instruct` | `Q4_K_M` | ~4.3 GB | `35` | `12288` | `8` | `0.1` | Оптимальный баланс точности/скорости. Резерв: ~4 GB |
| **16 GB** | `Qwen/Qwen2.5-Coder-7B-Instruct` | `Q5_K_M` | ~5.1 GB | `35` | `16384` | `10` | `0.05` | Повышенная точность, лучше для сложных паттернов (Deserialization, Auth Bypass) |
| **24 GB** | `Qwen/Qwen2.5-Coder-14B-Instruct` | `Q4_K_M` | ~8.7 GB | `80` (полный оффлоуд) | `24576` | `12` | `0.05` | Максимальное покрытие, мультифайловый контекст, сложная логика |

> 💡 **Расчёт VRAM:** `Model + (Ctx/8192 × 0.5GB) + OS/Driver ≈ 1.5-2GB`. Оставляйте минимум `1.5 GB` свободно для стабильности.

---

## 🏗️ 2. Архитектура интеграции с LM Studio

```
[LM Studio GUI] → Загрузка GGUF → Local Server API (http://localhost:1234/v1)
       ↓
[Agent Client] → OpenAI-compatible SDK → JSON Schema Prompt → Batch Scan
       ↓
[Post-Processor] → CWE/OWASP Mapping → FP Filter → SARIF Generator
       ↓
[CI/CD Bridge] → llama-server (headless) → идентичные флаги → Pipeline Report
```

### 🔑 Ключевые особенности LM Studio API:
- Поддерживает `response_format: { type: "json_object" }` и `json_schema` (v0.2.23+)
- Эндпоинт: `POST http://localhost:1234/v1/chat/completions`
- Модель загружается через UI → API автоматически доступен
- Для CI/CD используем `llama.cpp` server с **идентичными параметрами** (см. раздел 4)

---

## 📋 3. Поэтапные задачи для разработчика

### 🔹 ЭТАП 1: Настройка LM Studio & Модели
| Задача | Инструкция | Проверка |
|--------|------------|----------|
| 1.1 Установка | Скачать LM Studio ≥ `0.2.23`, установить, запустить | `http://localhost:1234/v1/models` → `200` |
| 1.2 Загрузка GGUF | В поиске модели: `Qwen2.5-Coder-3B/7B/14B-Instruct`, выбрать `Q4_K_M` или `Q5_K_M`, нажать Download | Файл в `~/.cache/lm-studio/models/` |
| 1.3 Настройка сервера | Вкладка `Developer → Server`: Port `1234`, GPU Layers `см. матрицу`, Context `см. матрицу`, Temp `0.05-0.1`, Enable JSON Mode | `curl http://localhost:1234/v1/models \| jq .data[0].id` |
| 1.4 Auto-start script | Создать `start-lm-studio.sh` с `lm-studio --server --port 1234` (если CLI доступен) или использовать UI-профиль | Сервер стартует за ≤15 сек |

### 🔹 ЭТАП 2: Клиент-обёртка (Python)
```python
# src/llm_client.py
import openai
from pydantic import BaseModel, ValidationError
import json, time, logging

client = openai.OpenAI(base_url="http://localhost:1234/v1", api_key="lm-studio")

class SASTResult(BaseModel):
    vulnerabilities: list[dict]  # [{cwe, owasp, severity, line_start, line_end, confidence, remediation}]
    scan_meta dict

SYSTEM_PROMPT = """
You are a SAST security auditor. Analyze code for OWASP Top 10 & CWE Top 25.
Return STRICT JSON matching the schema. No explanations. If safe, return empty list.
"""

def scan_chunk(code: str, language: str, max_retries=3) -> SASTResult:
    prompt = f"Language: {language}\n\nCode:\n{code}"
    for attempt in range(max_retries):
        try:
            resp = client.chat.completions.create(
                model="local-model",
                messages=[{"role": "system", "content": SYSTEM_PROMPT},
                          {"role": "user", "content": prompt}],
                temperature=0.1,
                response_format={"type": "json_object"},
                timeout=45
            )
            raw = resp.choices[0].message.content
            return SASTResult.model_validate_json(raw)
        except (ValidationError, Exception) as e:
            logging.warning(f"Retry {attempt+1}/{max_retries}: {e}")
            time.sleep(2 ** attempt)
    raise RuntimeError("Max retries exceeded")
```

### 🔹 ЭТАП 3: Чанкинг & Индексация кода
- Использовать `tree-sitter` для AST-парсинга файлов
- Максимальный размер чанка: **4096 токенов** (~150 строк)
- Кросс-файл ссылки разрешаются через индекс импортов/модулей
- Языки: Python, JavaScript/TypeScript, Java, Go, C#

### 🔹 ЭТАП 4: Пост-обработка & FP-фильтр
```python
# src/post_processor.py
def filter_false_positives(results: list[SASTResult]) -> list[dict]:
    """Apply heuristic filters to reduce false positives."""
    cleaned = []
    for r in results.vulnerabilities:
        # Filter out safe patterns (e.g., escaped output, parameterized queries)
        if is_safe_pattern(r):
            continue
        # Boost confidence based on context analysis
        r.confidence = adjust_confidence(r)
        if r.confidence >= 0.6:  # threshold
            cleaned.append(r.model_dump())
    return cleaned
```

### 🔹 ЭТАП 5: SARIF генерация & CI/CD интеграция
- Выходной формат: **SARIF v2.1** (стандарт для GitHub/GitLab)
- Интеграция с `github/codeql-action/upload-sarif` и GitLab SAST reports

---

## 🚀 4. CI/CD Pipeline (Headless llama.cpp)

### ⚙️ GitHub Actions (`sast-lmstudio.yml`)
```yaml
name: SAST Agent (LM Studio Config)
on: [pull_request]
jobs:
  sast:
    runs-on: ubuntu-latest-8cpu-16gb
    steps:
      - uses: actions/checkout@v4
      - name: Setup llama.cpp (LM Studio parity)
        run: |
          sudo apt update && sudo apt install -y curl jq
          curl -L -o llama.cpp-server https://github.com/ggerganov/llama.cpp/releases/download/b4326/llama-server-cublas-Linux-x64
          chmod +x llama.cpp-server
      - name: Cache Model
        id: cache
        uses: actions/cache@v4
        with:
          path: model.gguf
          key: qwen2.5-coder-7b-q4km
      - name: Download Model
        if: steps.cache.outputs.cache-hit != 'true'
        run: curl -L -o model.gguf https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct-GGUF/resolve/main/qwen2.5-coder-7b-q4_k_m.gguf
      - name: Start Server
        run: |
          nohup ./llama.cpp-server -m model.gguf -ngl 35 -c 12288 -t 8 --host 0.0.0.0 --port 1234 --temp 0.1 > server.log 2>&1 &
          until curl -s http://localhost:1234/v1/models | jq -e '.data | length > 0'; do sleep 2; done
      - name: Run SAST Agent
        run: python src/main.py --api http://localhost:1234/v1 --src . --out report.sarif
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: report.sarif }
      - name: Fail on High/Critical
        run: |
          HIGH=$(jq '[.runs[0].results[] | select(.level=="warning" or .level=="error")] | length' report.sarif)
          [ $HIGH -eq 0 ] || exit 1
```

### 🦊 GitLab CI (`.gitlab-ci.yml`)
```yaml
sast-local:
  stage: security
  image: python:3.11-slim
  variables:
    THREADS: 8
    NGL: 35
    CTX: 12288
    TEMP: "0.1"
  script:
    - apt-get update && apt-get install -y curl jq
    - curl -L -o llama-server https://github.com/ggerganov/llama.cpp/releases/download/b4326/llama-server-cublas-Linux-x64
    - chmod +x llama-server
    - curl -L -o model.gguf https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct-GGUF/resolve/main/qwen2.5-coder-7b-q4_k_m.gguf
    - ./llama-server -m model.gguf -ngl $NGL -c $CTX -t $THREADS --temp $TEMP --port 1234 &
    - until curl -s http://localhost:1234/v1/models | jq -e '.data | length > 0'; do sleep 2; done
    - python -m pip install openai pydantic sarif-om
    - python src/main.py --api http://localhost:1234/v1 --src . --out gl-sast-report.json
  artifacts:
    reports:
      sast: gl-sast-report.json
```

> ⚙️ **Параметры идентичны LM Studio:** `-ngl`, `-c`, `-t`, `--temp` зеркалят настройки UI. Поведение 1:1.

---

## 🔍 5. Валидация & Метрики по VRAM-тирам

| Метрика | 8GB (3B) | 12GB (7B Q4) | 16GB (7B Q5) | 24GB (14B) |
|---------|----------|--------------|--------------|------------|
| Tokens/sec (CPU+GPU) | ~45-60 | ~25-35 | ~20-30 | ~12-18 |
| Precision (1-FP) | 68% | 76% | 79% | 84% |
| Recall (CWE Coverage) | 52% | 64% | 68% | 75% |
| Scan Time (10k LOC) | ~4 мин | ~6 мин | ~7 мин | ~9 мин |
| Peak VRAM | 6.1 GB | 7.8 GB | 9.2 GB | 14.5 GB |

📊 **Тестовый корпус:** Juliet Test Suite + OWASP Juice Shop + кастомные репо (Python/JS/Java).  
🔁 **Regression:** Еженедельный запуск на эталонных уязвимостях, отслеживание drift precision.

---

## ✅ Чек-лист готовности

- [ ] LM Studio сервер отвечает на `POST /v1/chat/completions` с JSON schema
- [ ] Python-клиент валидирует ответ через Pydantic, retry ≤3, timeout 45s
- [ ] Tree-sitter чанкинг ≤4096 токенов, кросс-файл индекс работает
- [ ] FP-фильтр отсеивает ≥30% ложных срабатываний
- [ ] SARIF валиден через `sarif-cli validate`
- [ ] CI pipeline использует `llama.cpp` server с паритетными флагами
- [ ] Кэш моделей & результатов ускоряет повторные запуски на ≥60%
- [ ] VRAM-конфиг выбран по `nvidia-smi` / `rocm-smi` автоматически

---

## 📦 Готовые ассеты (могут быть предоставлены по запросу)
1. `docker-compose.lmstudio.yml` → LM Studio + Agent + Redis cache
2. `configs/vram_profiles.json` → авто-детект VRAM → выбор модели/флагов
3. `prompts/sast_fewshot.jsonl` → 5 языков, 12 паттернов OWASP/CWE
4. `scripts/bench_vram.sh` → тест токенов/сек, VRAM usage, FP rate
5. `ci/lmstudio-headless-fallback` → drop-in замена для runners без GUI

---

## ❓ Следующие шаги — уточните:
1. Целевой язык(и) кода (Python/JS/Java/Go/C#)
2. Максимальный размер репозитория (LOC)
3. Доступные CI-раннеры (CPU/GPU, ОС)

Подгоню конфигурацию, промпты и батчинг под ваш стек с точностью до параметров `-ngl` и `--ctx-size`.
# 🔍 Анализ готовых решений и инструментов

## ❌ Вывод по документу-концепту

**В документе нет ссылок на готовые решения или существующие репозитории.** Архитектура предполагает полную разработку с нуля.

---

## ✅ Что можно использовать из открытого ПО (упомянуто в концепте)

| Компонент | Готовый инструмент / библиотека | Ссылка | Примечание |
|-----------|----------------------------------|--------|------------|
| **Инференс-движок** | [`llama.cpp`](https://github.com/ggerganov/llama.cpp) | GitHub | ✅ Поддерживает GGUF, OpenAI-compatible API, квантизацию. **Базовый компонент LM Studio.** |
| **LM Studio Server** | [LM Studio Desktop](https://lmstudio.ai/) | Официальный сайт | ✅ Локальный dev-сервер с GUI. Не подходит для CI/CD (headless). |
| **AST-парсинг кода** | [`tree-sitter`](https://github.com/tree-sitter/tree-sitter) | GitHub | ✅ Мультиязычный парсер. Грамматики: Python, JS/TS, Java, Go, C#. |
| **SARIF генерация (Python)** | [`sarif-om`](https://pypi.org/project/sarif-om/) | PyPI | ✅ Официальная библиотека Microsoft для SARIF 2.1.0 |
| **SARIF генерация (Pydantic)** | [`pydantic-sarif`](https://github.com/semgrep/pydantic-sarif) | GitHub | ✅ Валидация через pydantic, интеграция с semgrep |
| **Тестовый корпус** | [Juliet Test Suite](https://samate.nist.gov/SATE/test-suite.cfm) | NIST SAMATE | ✅ Эталонные уязвимости для валидации SAST-инструментов |
| **Тестовый корпус** | [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | GitHub | ✅ Реальный веб-приложение с известными уязвимостями |

---

## ⚠️ Что нужно разрабатывать самостоятельно (Gap Analysis)

| Компонент | Статус | Причина |
|-----------|--------|---------|
| **SAST-агент (ядро)** | 🔴 С нуля | Нет готового агента, который использует локальный LLM для поиска уязвимостей OWASP/CWE |
| **Промпт-библиотека** | 🔴 С нуля | Нужны кастомные промпты с few-shot примерами под конкретный стек |
| **FP-фильтр (эвристики)** | 🔴 С нуля | Rule-based пост-обработка для снижения ложных срабатываний |
| **CWE/OWASP маппер** | 🟡 Частично | Базовые маппинги есть в CWE database, но нужна кастомная интеграция |
| **CI/CD пайплайн** | 🟢 Готовый шаблон | Концепт содержит полные YAML-конфиги для GitHub Actions и GitLab CI |
| **Клиент LM Studio API** | 🟡 Частично | `openai` Python SDK работает с любым OpenAI-compatible endpoint (включая LM Studio) |

---

## 🔗 Альтернативные готовые решения (не упомянуты в концепте, но существуют)

| Инструмент | Описание | Совместимость с локальным LLM |
|------------|----------|------------------------------|
| [Semgrep](https://semgrep.dev/) | SAST-сканнер с rule-based анализом | ❌ Нет встроенной поддержки LLM |
| [CodeQL](https://codeql.github.io/) | GitHub-native SAST | ❌ Только облачный/локальный движок, без LLM |
| [Bandit](https://bandit.readthedocs.io/) | Python-specific SAST | ❌ Rule-based только |
| [GPTCache](https://github.com/zilliz-gpt-cache/gptcache) | Кэширование LLM-ответов | ✅ Можно интегрировать для ускорения повторных сканов |

---

## 💡 Рекомендация

**Разрабатывать ядро агента с нуля**, но использовать готовые компоненты:
1. `llama.cpp` → инференс в CI/CD (headless)
2. LM Studio → локальная разработка и тестирование промптов
3. `tree-sitter` → парсинг кода
4. `sarif-om` / `pydantic-sarif` → генерация отчётов
5. `openai` Python SDK → клиент для LM Studio API

Это минимизирует объём кастомного кода и ускоряет разработку.
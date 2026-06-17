import asyncio
from src.llm_client.client import LLMClient
import logging

logging.basicConfig(level=logging.INFO)

async def test_connection():
    # Используем URL, который мы проверили через curl
    client = LLMClient(api_url="http://localhost:1234/v1")
    
    print("--- Запуск тестового запроса к LLM ---")
    try:
        # Пробуем отправить очень простой запрос
        result = client.scan_chunk(
            code="print('hello world')",
            language="python"
        )
        print("Успех!")
        print(f"Результат: {result}")
    except Exception as e:
        print(f"Ошибка при запросе: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    asyncio.run(test_connection())
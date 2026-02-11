# 🔧 Устранение неполадок Project Fenrir

## Общие проблемы и решения

### 1. "Не работает" - Что проверить в первую очередь

#### Проверка установки зависимостей
```bash
pip install -r requirements.txt
```

#### Проверка импортов
```bash
python -c "from core.database import ThreatDatabase; print('OK')"
```

#### Проверка прав администратора (Windows)
- Правой кнопкой мыши на PowerShell → "Запуск от имени администратора"
- Или используйте `start.bat` от администратора

### 2. Ошибка: "Permission denied" при захвате пакетов

**Решение:**
- Запустите `main.py` от имени администратора
- Установите Npcap для Windows: https://npcap.com/
- При установке выберите "WinPcap API-compatible Mode"

### 3. Honeypot не запускается

**Причины:**
- Нет прав администратора
- Порты 22 или 80 уже заняты другими сервисами

**Решение:**
```bash
# Проверьте, какие порты заняты (Windows)
netstat -ano | findstr ":22"
netstat -ano | findstr ":80"
```

### 4. Dashboard не показывает данные

**Причины:**
- `main.py` не запущен
- База данных пуста (система собирает baseline)
- Нет сетевого трафика

**Решение:**
1. Убедитесь, что `main.py` запущен и работает
2. Подождите, пока система соберет первые 1000 пакетов для baseline
3. Проверьте логи в `logs/system.log`

### 5. Ошибка импорта модулей

**Решение:**
```bash
# Убедитесь, что вы в правильной директории
cd D:\Experiment

# Проверьте структуру проекта
dir core
```

### 6. Streamlit не запускается

**Решение:**
```bash
# Установите Streamlit
pip install streamlit

# Запустите
streamlit run app.py
```

### 7. Ошибки с кодировкой (Windows)

Если видите ошибки типа `UnicodeEncodeError`:
- Используйте PowerShell или Command Prompt с UTF-8
- Или запускайте через `.bat` файлы

## Пошаговая диагностика

### Шаг 1: Проверка Python
```bash
python --version
# Должно быть Python 3.10 или выше
```

### Шаг 2: Проверка зависимостей
```bash
python -c "import scapy; import streamlit; import sklearn; print('All OK')"
```

### Шаг 3: Проверка структуры проекта
```
Experiment/
├── core/
│   ├── __init__.py
│   ├── sniffer.py
│   ├── ml_logic.py
│   ├── honeypot.py
│   ├── database.py
│   └── geoip.py
├── main.py
├── app.py
└── requirements.txt
```

### Шаг 4: Запуск в правильном порядке

1. **Терминал 1 (от администратора):**
   ```bash
   python main.py
   ```

2. **Терминал 2:**
   ```bash
   streamlit run app.py
   ```

3. Откройте браузер: `http://localhost:8501`

## Логи и отладка

### Просмотр логов
```bash
# Windows
type logs\system.log

# Linux/Mac
cat logs/system.log
```

### Включение детального логирования

В `main.py` измените уровень:
```python
logger.add("logs/system.log", level="DEBUG")
```

## Частые ошибки

### "ModuleNotFoundError: No module named 'core'"
- Убедитесь, что запускаете из директории `D:\Experiment`
- Проверьте наличие `core/__init__.py`

### "OSError: [WinError 10013] An attempt was made to access a socket"
- Запустите от имени администратора
- Закройте другие программы, использующие порты 22/80

### "Scapy: No module named 'scapy'"
```bash
pip install scapy
```

## Получение помощи

Если проблема не решена:
1. Проверьте логи в `logs/system.log`
2. Убедитесь, что все зависимости установлены
3. Проверьте права администратора
4. Убедитесь, что Npcap установлен (Windows)




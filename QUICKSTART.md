# 🚀 Быстрый старт Project Fenrir

## Минимальные требования

1. Python 3.10+
2. Права администратора
3. Npcap (Windows) - https://npcap.com/

## Быстрый запуск (3 шага)

### Шаг 1: Установка зависимостей
```bash
pip install -r requirements.txt
```

### Шаг 2: Запуск системы мониторинга
**Откройте PowerShell от имени администратора:**
```powershell
cd D:\Experiment
python main.py
```

Вы должны увидеть:
```
============================================================
  Project Fenrir - Network Threat Monitoring System
============================================================

✅ System started successfully!
📊 Open Streamlit dashboard: streamlit run app.py
⏹️  Press Ctrl+C to stop
```

### Шаг 3: Запуск Dashboard
**В новом терминале (можно без админа):**
```powershell
cd D:\Experiment
streamlit run app.py
```

Откройте браузер: **http://localhost:8501**

## Альтернативный способ (через .bat файлы)

1. Правой кнопкой на `start.bat` → "Запуск от имени администратора"
2. В новом окне: `start_dashboard.bat`

## Что делать, если не работает?

### Проверка 1: Все ли установлено?
```bash
python -c "import scapy, streamlit, sklearn; print('OK')"
```

### Проверка 2: Правильная директория?
```bash
cd D:\Experiment
dir core
```

### Проверка 3: Права администратора?
- Правой кнопкой на PowerShell → "Запуск от имени администратора"

### Проверка 4: Npcap установлен?
- Скачайте с https://npcap.com/
- Установите с опцией "WinPcap API-compatible Mode"

## Первые шаги после запуска

1. **Подождите 1-2 минуты** - система собирает baseline (первые 1000 пакетов)
2. **Проверьте логи**: `logs/system.log`
3. **Откройте Dashboard** - данные появятся после обнаружения угроз

## Важно!

- `main.py` должен работать постоянно для захвата трафика
- Dashboard (`app.py`) можно закрыть и открыть снова
- Для остановки нажмите `Ctrl+C` в терминале с `main.py`

## Нужна помощь?

См. `TROUBLESHOOTING.md` для детальной диагностики.




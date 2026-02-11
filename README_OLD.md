# 🛡️ Project Fenrir - Network Threat Monitoring System

**Advanced IDS/IPS System with Machine Learning Threat Detection**

Project Fenrir - это автономная система мониторинга сетевых угроз класса IDS/IPS с графическим интерфейсом. Система захватывает сетевой трафик, анализирует его с помощью Machine Learning и визуализирует атаки на карте мира в реальном времени.

## 🚀 Возможности

- **Захват сетевого трафика** - Использует Scapy для перехвата пакетов в реальном времени
- **ML-детекция угроз** - Isolation Forest для обнаружения аномалий
- **Honeypot мониторинг** - Отслеживание портов 22 (SSH) и 80 (HTTP)
- **Визуализация угроз** - 3D карта мира с дугами атак в реальном времени
- **База данных инцидентов** - SQLite для хранения истории угроз
- **Графический интерфейс** - Современный Streamlit dashboard

## 📋 Требования

- Python 3.10+
- Windows/Linux/macOS
- Права администратора (для захвата пакетов и honeypot)
- Npcap (Windows) или libpcap (Linux/macOS) для Scapy

## 🔧 Установка

### 1. Клонирование репозитория

```bash
git clone <repository-url>
cd Experiment
```

### 2. Установка зависимостей

```bash
pip install -r requirements.txt
```

### 3. Установка Npcap (Windows)

Для работы на Windows необходимо установить Npcap:
- Скачайте с https://npcap.com/
- Установите с опцией "WinPcap API-compatible Mode"

### 4. (Опционально) GeoIP Database

Для точного определения координат по IP адресам:
- Скачайте GeoLite2-City.mmdb с https://www.maxmind.com/
- Поместите в корень проекта или укажите путь в `core/geoip.py`

## 🎯 Запуск проекта

### ⚠️ ВАЖНО: Запуск от имени администратора

**Windows:**
1. Откройте PowerShell или Command Prompt **от имени администратора**
2. Перейдите в директорию проекта:
   ```powershell
   cd D:\Experiment
   ```
3. Запустите основную систему:
   ```powershell
   python main.py
   ```
4. В другом терминале (также от администратора) запустите Streamlit:
   ```powershell
   streamlit run app.py
   ```

**Linux/macOS:**
```bash
sudo python3 main.py
# В другом терминале:
streamlit run app.py
```

### Альтернативный способ (Windows)

1. Правой кнопкой мыши на `main.py` → "Запуск от имени администратора"
2. Правой кнопкой мыши на `app.py` → "Запуск от имени администратора" (или через терминал)

## 📊 Использование

### Основная система (main.py)

- Захватывает сетевой трафик
- Анализирует пакеты с помощью ML
- Мониторит honeypot порты
- Сохраняет угрозы в базу данных

### Dashboard (app.py)

Откройте браузер на `http://localhost:8501`:

- **Sidebar**: Кнопки Start/Stop мониторинга
- **Metrics**: Threat Score, Total Threats, Critical Threats
- **Global Threat Map**: 3D карта с дугами атак
- **Recent Incidents**: Таблица последних 10 инцидентов

## 🏗️ Структура проекта

```
Experiment/
├── core/
│   ├── __init__.py
│   ├── sniffer.py          # NetworkEye - захват пакетов
│   ├── ml_logic.py         # ThreatDetector - ML детекция
│   ├── honeypot.py         # GhostPort - honeypot модуль
│   ├── database.py         # ThreatDatabase - SQLite хранилище
│   └── geoip.py            # GeoIPResolver - определение координат
├── models/                 # Сохраненные ML модели
├── data/                   # База данных SQLite
├── logs/                   # Логи системы
├── main.py                 # Точка входа системы
├── app.py                  # Streamlit dashboard
├── requirements.txt        # Зависимости
└── README.md              # Документация
```

## 🔍 Как это работает

1. **NetworkEye** захватывает пакеты через Scapy
2. Извлекаются признаки: IP, порты, размер, TCP флаги, энтропия
3. **ThreatDetector** анализирует пакеты:
   - Первые 1000 пакетов → baseline обучение
   - Isolation Forest определяет аномалии
4. **GhostPort** отслеживает подключения к портам 22/80
5. Все угрозы сохраняются в **ThreatDatabase**
6. **Streamlit Dashboard** визуализирует данные в реальном времени

## 📝 Логирование

Все логи сохраняются в `logs/system.log`:
- Ротация при достижении 10 MB
- Хранение последних 7 дней
- Уровень логирования: INFO

## ⚙️ Конфигурация

### Изменение портов honeypot

В `core/honeypot.py`:
```python
self.honeypot = GhostPort(callback, ports=[22, 80, 443])
```

### Изменение размера baseline

В `core/ml_logic.py`:
```python
self.detector = ThreatDetector(baseline_size=2000)
```

### Изменение интерфейса захвата

В `main.py`:
```python
self.sniffer = NetworkEye(self.packet_queue, interface="eth0")
```

## 🛡️ Безопасность

- Система требует прав администратора для работы
- Honeypot порты должны быть закрыты для реальных сервисов
- Не используйте на production системах без тестирования
- Логи могут содержать чувствительную информацию

## 🐛 Устранение неполадок

**Ошибка: "Permission denied" при захвате пакетов**
- Запустите от имени администратора
- Установите Npcap (Windows) или libpcap (Linux)

**Honeypot не запускается**
- Проверьте права администратора
- Убедитесь, что порты 22/80 не заняты другими сервисами

**Нет данных на карте**
- Дождитесь обнаружения угроз
- Проверьте логи в `logs/system.log`
- Убедитесь, что система собирает baseline (первые 1000 пакетов)

## 📄 Лицензия

Этот проект создан в образовательных целях.

## 👨‍💻 Автор

Project Fenrir - Advanced Network Threat Monitoring System

---

**⚠️ ВНИМАНИЕ**: Этот инструмент предназначен только для легального использования на собственных сетях или с явного разрешения. Несанкционированный мониторинг сетей является незаконным.




# 🛡️ Project Fenrir - Network Threat Monitoring System

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://python.org)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.28%2B-red.svg)](https://streamlit.io)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)]()
[![Security](https://img.shields.io/badge/Security-IDS%2FIPS-orange.svg)]()

**Advanced IDS/IPS System with Machine Learning Threat Detection**

Project Fenrir - это интеллектуальная система мониторинга сетевых угроз класса IDS/IPS с современным веб-интерфейсом. Система захватывает сетевой трафик в реальном времени, анализирует его с помощью машинного обучения и визуализирует атаки на интерактивной 3D карте мира.

## ✨ Ключевые возможности

- 🌐 **Захват сетевого трафика** - Scapy для перехвата пакетов в реальном времени
- 🤖 **ML-детекция угроз** - Isolation Forest для обнаружения аномалий
- 🍯 **Honeypot мониторинг** - Отслеживание портов (SSH, HTTP, HTTPS, RDP)
- 🗺️ **3D визуализация угроз** - Интерактивная карта мира с дугами атак
- 💾 **База данных инцидентов** - SQLite для хранения истории угроз
- 🎨 **Современный UI** - Streamlit dashboard с темной темой
- ⚙️ **Гибкая конфигурация** - YAML настройки для всех компонентов
- 📊 **Real-time метрики** - Threat Score, статистика инцидентов

## 🚀 Быстрый старт

### Предварительные требования

- **Python 3.10+**
- **Права администратора** (для захвата пакетов и honeypot)
- **Npcap** (Windows) или **libpcap** (Linux/macOS)

### Установка

```bash
# Клонирование репозитория
git clone https://github.com/yourusername/project-fenrir.git
cd project-fenrir

# Установка зависимостей
pip install -r requirements.txt

# Установка Npcap (только Windows)
# Скачайте с https://npcap.com/ и установите с опцией "WinPcap API-compatible Mode"
```

### Запуск

#### 🖥️ Способ 1: Автоматический (Windows)

```bash
# Запуск от имени администратора
start_dashboard.bat
```

#### ⌨️ Способ 2: Ручной

```bash
# Терминал 1 (от имени администратора)
python main.py

# Терминал 2
streamlit run app.py
```

Откройте `http://localhost:8501` в браузере.

## 📖 Детальное руководство

### 🏗️ Архитектура системы

```
Project Fenrir Architecture
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   NetworkEye    │───▶│  ThreatDetector  │───▶│ ThreatDatabase  │
│  (Packet Sniffer)│    │   (ML Analysis)  │    │   (SQLite)      │
└─────────────────┘    └──────────────────┘    └─────────────────┘
         │                       │                       │
         ▼                       ▼                       ▼
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   GhostPort     │    │  GeoIPResolver   │    │ Streamlit UI    │
│   (Honeypot)    │    │ (Location API)   │    │  (Dashboard)    │
└─────────────────┘    └──────────────────┘    └─────────────────┘
```

### 📊 Компоненты системы

#### 1. **NetworkEye** (`core/sniffer.py`)
- Захват пакетов через Scapy AsyncSniffer
- Извлечение признаков: IP, порты, размер, TCP флаги, энтропия
- Thread-safe очередь для обработки

#### 2. **ThreatDetector** (`core/ml_logic.py`)
- Isolation Forest для аномалии
- Автоматическое обучение baseline (первые 1000 пакетов)
- Сохранение/загрузка моделей

#### 3. **GhostPort** (`core/honeypot.py`)
- Мониторинг портов: 22 (SSH), 80 (HTTP), 443 (HTTPS), 3389 (RDP)
- Обнаружение сканирования портов
- Callback система для уведомлений

#### 4. **ThreatDatabase** (`core/database.py`)
- Thread-safe SQLite хранилище
- Автоматическое создание schema
- Индексированные запросы

### ⚙️ Конфигурация

Система использует `config.yaml` для настроек:

```yaml
# Основные настройки
honeypot:
  ports: [22, 80, 443, 3389]  # Мониторимые порты
  timeout: 5.0

ml:
  baseline_size: 1000          # Размер обучающей выборки
  contamination: 0.1           # Уровень аномалии

dashboard:
  auto_refresh_seconds: 3      # Частота обновления
  max_threats_display: 50      # Максимум угроз на карте
```

### 🎯 Использование интерфейса

1. **Запуск мониторинга** - Кнопка "🚀 Start Monitoring" в sidebar
2. **Просмотр метрик** - Threat Score, Total Threats, Critical Threats
3. **Карта угроз** - 3D визуализация с дугами атак
4. **Таблица инцидентов** - Последние 10 обнаруженных угроз
5. **Статус системы** - Индикаторы работы компонентов

## 🔧 Разработка

### Структура проекта

```
project-fenrir/
├── core/                   # Основные модули
│   ├── __init__.py
│   ├── config.py          # 🔧 Конфигурация системы
│   ├── database.py        # 💾 База данных
│   ├── geoip.py           # 🌍 Геолокация
│   ├── honeypot.py        # 🍯 Honeypot
│   ├── ml_logic.py        # 🤖 ML детекция
│   └── sniffer.py         # 📡 Захват пакетов
├── models/                # Сохраненные ML модели
├── data/                  # База данных SQLite
├── logs/                  # Логи системы
├── tests/                 # Unit тесты
├── config.yaml            # 📄 Конфигурационный файл
├── main.py                # 🚀 Точка входа
├── app.py                 # 🎨 Streamlit dashboard
├── requirements.txt       # 📦 Зависимости
└── README.md             # 📖 Документация
```

### Тестирование

```bash
# Запуск тестов
python -m pytest tests/ -v

# Тестирование с покрытием
python -m pytest tests/ --cov=core --cov-report=html
```

### Логирование

Логи сохраняются в `logs/system.log`:
- Ротация при 10 MB
- Хранение 7 дней
- Формат: `YYYY-MM-DD HH:mm:ss | LEVEL | MODULE - MESSAGE`

## 🛡️ Безопасность

- ⚠️ **Требуются права администратора** для захвата пакетов
- 🔒 **Honeypot порты** должны быть свободны от реальных сервисов
- 🚫 **Не используйте в production** без тщательного тестирования
- 📝 **Логи могут содержать** чувствительную информацию

## 🔍 Устранение неполадок

### Частые проблемы

| Проблема | Решение |
|----------|---------|
| `Permission denied` | Запустите от имени администратора |
| `Npcap not found` | Установите Npcap с https://npcap.com/ |
| `Port already in use` | Измените порты в `config.yaml` |
| `No data on map` | Дождитесь обнаружения угроз или проверьте логи |
| `Module not found` | Установите зависимости: `pip install -r requirements.txt` |

### Диагностика

```bash
# Проверка зависимостей
pip list | grep -E "(scapy|streamlit|scikit-learn)"

# Проверка прав администратора
python -c "import os; print('Admin:', os.getuid() == 0 if hasattr(os, 'getuid') else 'Run as Admin')"

# Тест захвата пакетов
python -c "from scapy.all import AsyncSniffer; print('Scapy OK')"
```

## 📈 Roadmap

- [ ] 🔔 **Система уведомлений** - Email/Slack/Webhook alerts
- [ ] 🌐 **Поддержка IPv6** - Расширенный мониторинг
- [ ] 📊 **Аналитика атак** - Статистика и тренды
- [ ] 🔗 **API интеграция** - REST API для внешних систем
- [ ] 🐳 **Docker контейнер** - Упрощенная деплоймент
- [ ] 📱 **Мобильное приложение** - React Native dashboard

## 🤝 Вклад в проект

1. Fork репозитория
2. Создайте feature branch (`git checkout -b feature/amazing-feature`)
3. Commit изменения (`git commit -m 'Add amazing feature'`)
4. Push в branch (`git push origin feature/amazing-feature`)
5. Откройте Pull Request

## 📄 Лицензия

Этот проект распространяется под лицензией MIT. См. [LICENSE](LICENSE) для деталей.

## ⚠️ Дисклеймер

**ВНИМАНИЕ**: Этот инструмент предназначен только для легального использования на собственных сетях или с явного разрешения. Несанкционированный мониторинг сетей является незаконным. Автор не несет ответственности за misuse данного ПО.

## 👨‍💻 Контакты

- **Project**: Project Fenrir
- **Version**: 2.0.0
- **Last Updated**: 2024

---

<div align="center">

**🛡️ Project Fenrir - Advanced Network Threat Monitoring System**

*Made with ❤️ for cybersecurity professionals*

</div>

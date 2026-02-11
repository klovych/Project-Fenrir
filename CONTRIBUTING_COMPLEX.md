# Contributing to Project Fenrir

Thank you for your interest in contributing to Project Fenrir! This document provides guidelines and information for contributors.

## 🤝 How to Contribute

### Reporting Bugs

- Use the [GitHub Issues](https://github.com/yourusername/project-fenrir/issues) page
- Provide detailed information about the bug
- Include steps to reproduce the issue
- Add screenshots if applicable
- Specify your operating system and Python version

### Suggesting Features

- Open an issue with the "enhancement" label
- Describe the feature in detail
- Explain why it would be useful
- Provide implementation ideas if you have them

### Code Contributions

1. **Fork the repository**
   ```bash
   git clone https://github.com/yourusername/project-fenrir.git
   cd project-fenrir
   ```

2. **Create a feature branch**
   ```bash
   git checkout -b feature/your-feature-name
   ```

3. **Make your changes**
   - Follow the existing code style
   - Add tests for new functionality
   - Update documentation if needed

4. **Run tests**
   ```bash
   python -m pytest tests/ -v
   ```

5. **Commit your changes**
   ```bash
   git commit -m "feat: add your feature description"
   ```

6. **Push to your fork**
   ```bash
   git push origin feature/your-feature-name
   ```

7. **Create a Pull Request**
   - Provide a clear description of your changes
   - Link any related issues
   - Include screenshots if applicable

## 📝 Code Style

### Python Style Guide

- Follow [PEP 8](https://www.python.org/dev/peps/pep-0008/)
- Use 4 spaces for indentation
- Maximum line length: 88 characters
- Use f-strings for string formatting
- Add type hints where appropriate

### Documentation

- Add docstrings to all functions and classes
- Use Google-style docstrings
- Include parameter types and return values
- Add examples for complex functions

Example:
```python
def analyze_packet(packet_data: Dict[str, Any]) -> Dict[str, Any]:
    """Analyze network packet for threats.
    
    Args:
        packet_data: Dictionary containing packet information
        
    Returns:
        Dictionary with analysis results including threat score
        
    Example:
        >>> packet = {'src_ip': '192.168.1.1', 'dst_port': 80}
        >>> result = analyze_packet(packet)
        >>> print(result['threat_score'])
        25.5
    """
    pass
```

### Commit Messages

Use [Conventional Commits](https://www.conventionalcommits.org/) format:

- `feat:` New feature
- `fix:` Bug fix
- `docs:` Documentation changes
- `style:` Code style changes (formatting, etc.)
- `refactor:` Code refactoring
- `test:` Adding or updating tests
- `chore:` Maintenance tasks

Examples:
```
feat: add IPv6 support to network sniffer
fix: resolve memory leak in packet processing
docs: update installation guide
test: add unit tests for threat detector
```

## 🧪 Testing

### Running Tests

```bash
# Run all tests
python -m pytest tests/ -v

# Run with coverage
python -m pytest tests/ --cov=core --cov-report=html

# Run specific test file
python -m pytest tests/test_database.py -v

# Run with specific pattern
python -m pytest tests/ -k "test_threat" -v
```

### Writing Tests

- Test files should be named `test_*.py`
- Test classes should inherit from `unittest.TestCase`
- Test methods should be named `test_*`
- Use descriptive test names
- Test both success and failure cases
- Mock external dependencies

Example:
```python
import unittest
from unittest.mock import Mock, patch
from core.database import ThreatDatabase

class TestThreatDatabase(unittest.TestCase):
    def setUp(self):
        self.db = ThreatDatabase(':memory:')
    
    def test_add_threat(self):
        threat_data = {
            'src_ip': '192.168.1.1',
            'threat_score': 85.0
        }
        self.db.add_threat(threat_data)
        
        threats = self.db.get_recent_threats(limit=1)
        self.assertEqual(len(threats), 1)
        self.assertEqual(threats[0]['src_ip'], '192.168.1.1')
```

## 🔧 Development Setup

### Prerequisites

- Python 3.10+
- Git
- Virtual environment (recommended)

### Setup Steps

1. **Clone and setup environment**
   ```bash
   git clone https://github.com/yourusername/project-fenrir.git
   cd project-fenrir
   python -m venv venv
   
   # Windows
   venv\Scripts\activate
   
   # Linux/macOS
   source venv/bin/activate
   ```

2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   pip install -r requirements-dev.txt  # If available
   ```

3. **Install pre-commit hooks** (optional)
   ```bash
   pre-commit install
   ```

### Development Tools

- **Code formatting**: `black` or `autopep8`
- **Linting**: `flake8` or `pylint`
- **Type checking**: `mypy`
- **Testing**: `pytest`
- **Documentation**: `sphinx`

## 📋 Project Structure

```
project-fenrir/
├── core/                   # Core modules
│   ├── __init__.py
│   ├── config.py          # Configuration management
│   ├── database.py        # Database operations
│   ├── geoip.py           # GeoIP resolution
│   ├── honeypot.py        # Honeypot functionality
│   ├── logger.py          # Enhanced logging
│   ├── ml_logic.py        # Machine learning logic
│   └── sniffer.py         # Network packet sniffing
├── tests/                 # Test suite
│   ├── __init__.py
│   ├── test_config.py
│   ├── test_database.py
│   └── test_ml_logic.py
├── data/                  # Data files (gitignored)
├── logs/                  # Log files (gitignored)
├── models/                # ML models (gitignored)
├── config.yaml            # Configuration file
├── main.py                # Main application entry point
├── app.py                 # Streamlit dashboard
├── requirements.txt       # Production dependencies
├── requirements-dev.txt   # Development dependencies
├── README.md             # Project documentation
├── CONTRIBUTING.md       # Contribution guidelines
├── LICENSE               # MIT License
└── .gitignore           # Git ignore file
```

## 🚀 Release Process

1. Update version number in `__init__.py`
2. Update `CHANGELOG.md` with release notes
3. Create a new release on GitHub
4. Tag the release: `git tag v1.0.0`
5. Push tags: `git push origin --tags`

## 📞 Getting Help

- Create an issue for questions or problems
- Check existing issues and documentation
- Join our discussions (if available)

## 🏆 Recognition

Contributors will be recognized in:
- README.md contributors section
- Release notes
- Special thanks in documentation

Thank you for contributing to Project Fenrir! 🛡️

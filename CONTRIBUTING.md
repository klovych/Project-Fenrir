# Contributing to Project Fenrir

Thanks for wanting to help! Here's how you can contribute.

## How to Contribute

### Reporting Bugs

- Open an issue on GitHub
- Describe the bug in detail
- Include steps to reproduce it
- Add your OS and Python version

### Suggesting Features

- Open an issue with "enhancement" label
- Explain what the feature should do
- Why it would be useful

### Code Changes

1. **Fork the repo**
   ```bash
   git clone https://github.com/yourusername/project-fenrir.git
   cd project-fenrir
   ```

2. **Make a branch**
   ```bash
   git checkout -b your-feature-name
   ```

3. **Make your changes**
   - Follow the existing code style
   - Add tests for new stuff
   - Update docs if needed

4. **Test your changes**
   ```bash
   python -m pytest tests/ -v
   ```

5. **Commit and push**
   ```bash
   git commit -m "add your feature description"
   git push origin your-feature-name
   ```

6. **Make a Pull Request**
   - Describe what you changed
   - Link any related issues

## Code Style

- Follow PEP 8
- Use 4 spaces for indentation
- Add docstrings to functions
- Use type hints when possible

Example:
```python
def analyze_packet(packet_data):
    """Analyze a network packet for threats.
    
    Args:
        packet_data: Dictionary with packet info
        
    Returns:
        Dictionary with analysis results
    """
    # Your code here
    pass
```

## Testing

```bash
# Run all tests
python -m pytest tests/ -v

# Run with coverage
python -m pytest tests/ --cov=core
```

## Development Setup

```bash
git clone https://github.com/yourusername/project-fenrir.git
cd project-fenrir
python -m venv venv

# Windows
venv\Scripts\activate

# Linux/macOS  
source venv/bin/activate

pip install -r requirements.txt
```

## Project Structure

```
project-fenrir/
├── core/          # Main modules
├── tests/         # Test files
├── config.yaml    # Settings
├── main.py        # Main program
├── app.py         # Web dashboard
└── requirements.txt
```

## Questions?

- Create an issue for questions
- Check existing issues first
- Be nice to others :)

Thanks for contributing! 🛡️

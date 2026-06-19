from setuptools import setup, find_packages

setup(
    name="vhunt",
    version="1.0.0",
    description="V Hunt - Cyber Threat Intelligence Fusion & Prediction Platform",
    author="V Hunt Team",
    packages=find_packages(),
    install_requires=[
        "flask>=2.3.0",
        "flask-socketio>=5.3.0",
        "requests>=2.31.0",
        "rich>=13.0.0",
        "click>=8.1.0",
        "python-dotenv>=1.0.0",
        "aiohttp>=3.9.0",
        "asyncio",
        "jinja2>=3.1.0",
        "markdown>=3.5.0",
        "python-dateutil>=2.8.0",
        "colorama>=0.4.6",
        "tabulate>=0.9.0",
        "schedule>=1.2.0",
        "anthropic>=0.25.0",
        "pyfiglet>=1.0.2",
        "humanize>=4.9.0",
    ],
    entry_points={
        "console_scripts": [
            "vhunt=cli.main:cli",
        ],
    },
    python_requires=">=3.9",
)

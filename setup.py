from setuptools import setup, find_packages

setup(
    name="capdna",
    version="0.1.0",
    description="Capability DNA — discover, track, and enforce software capabilities",
    packages=find_packages(),
    install_requires=[
        "click>=8.0",
        "rich>=13.0",
        "gitpython>=3.0",
    ],
    entry_points={
        "console_scripts": [
            "capdna=capdna.cli:main",
        ],
    },
    python_requires=">=3.10",
)
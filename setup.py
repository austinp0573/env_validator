#!/usr/bin/env python3

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="env-validator",
    version="2.1.0",
    author="Austin P",
    author_email="",
    description="Environment file validator with cloud integration",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/austinp0573/env_validator",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.6",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Topic :: Software Development :: Tools",
        "Topic :: System :: Systems Administration",
    ],
    python_requires=">=3.6",
    install_requires=[],
    extras_require={
        "cloud": [
            "boto3>=1.26.0",
            "azure-keyvault-secrets>=4.7.0",
            "azure-identity>=1.12.0",
            "google-cloud-secret-manager>=2.16.0",
        ],
        "dev": [
            "pytest>=7.0.0",
            "black>=22.0.0",
            "flake8>=4.0.0",
            "mypy>=0.950",
        ],
    },
    entry_points={
        "console_scripts": [
            "env-validator=env_validator.cli:main",
        ],
    },
    include_package_data=True,
    package_data={
        "env_validator": ["templates/*.env"],
    },
)

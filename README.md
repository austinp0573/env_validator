# env-validator

CLI tool for validating .env files and generating templates.

## Features

- Validates .env file format and checks for common issues
- Security scanning to detect plain text secrets and weak values
- Generate templates for different application types
- Support for web apps, microservices, and API services
- Basic validation rules and format checking

## Requirements

- Python 3.6+

## Installation

```bash
git clone <repo-url>
chmod +x env_validator.py
```

## Usage

### Validate .env files

```bash
python env_validator.py validate --file .env
python env_validator.py validate --file .env --type web-app
```

### Generate templates

```bash
python env_validator.py generate --template web-app --output .env.example
python env_validator.py generate --template microservice --output .env.microservice  
python env_validator.py generate --template api --output .env.api
```

### Security scanning

```bash
python env_validator.py security-scan --file .env
```

## Environment Types

### web-app
For web applications. Requires: `APP_NAME`, `APP_ENV`, `DATABASE_URL`, `SECRET_KEY`

### microservice  
For microservices. Requires: `SERVICE_NAME`, `SERVICE_PORT`, `DATABASE_URL`

### api
For API services. Requires: `API_KEY`, `API_BASE_URL`, `DATABASE_URL`

## What it checks

- File format and syntax
- Required variables for environment type
- Common security issues (plain text secrets, weak passwords)
- Development values in production configs

## Example

```bash
$ python env_validator.py validate --file .env --type web-app
Validating .env...
✅ Validation passed!
```

&nbsp;

**466f724a616e6574**

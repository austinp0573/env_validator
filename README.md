# env-validator

Enhanced environment file validator with cloud integration capabilities.

## Features

- Environment file validation and template generation
- Security scanning for secrets and weak configurations  
- Multi-cloud secret management (AWS, Azure, GCP)
- Cloud secret reference validation
- CI/CD pipeline integration
- Docker deployment support

## Requirements

- Python 3.6+
- Optional cloud SDKs (see requirements.txt)

## Installation

```bash
pip install -r requirements.txt
# or for basic usage: no dependencies required
```

## Usage

### Basic validation
```bash
python env_validator.py validate --file .env --type web-app
python env_validator.py security-scan --file .env
```

### Cloud integration
```bash
# Sync from AWS Secrets Manager
python env_validator.py sync-secrets --provider aws --secrets prod/api/secret --output .env.prod

# Push to cloud
python env_validator.py push-secrets --provider aws --file .env --secret-name dev/app/config

# Compare local vs cloud
python env_validator.py compare-secrets --provider aws --file .env --secrets prod/api/secret
```

### Docker deployment
```bash
docker build -t env-validator .
docker run -v $(pwd):/app env-validator validate --file /app/.env
```

## Cloud Secret References

Supports cloud secret references in templates:

```bash
# AWS Secrets Manager
SECRET_KEY=${aws:secretsmanager:prod/app/secret-key}

# Azure Key Vault  
API_KEY=${azure:keyvault:api-key}

# Google Cloud Secret Manager
JWT_SECRET=${gcp:secretmanager:jwt-secret}
```

## Deployment

See [DEPLOYMENT.md](DEPLOYMENT.md) for cloud deployment instructions.

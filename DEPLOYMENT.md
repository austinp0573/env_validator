# Deployment Guide

## Local Installation

### From Source
```bash
git clone <repository-url>
cd env-validator
pip install -e .[cloud,dev]
```

### From PyPI
```bash
pip install env-validator[cloud]
```

## Docker Deployment

### Build Image
```bash
docker build -t env-validator .
```

### Run Container
```bash
# Validate local file
docker run --rm -v $(pwd):/app env-validator validate --file /app/.env

# With AWS credentials
docker run --rm \
  -v $(pwd):/app \
  -v ~/.aws:/home/validator/.aws:ro \
  env-validator sync-secrets --provider aws --secrets prod/api/key --output /app/.env.prod
```

### Docker Compose
```bash
# Start development environment
docker-compose up dev

# Run validation
docker-compose run env-validator validate --file .env.example
```

## Cloud Deployments

### AWS Lambda

Create `lambda_function.py`:
```python
import json
from env_validator import EnvValidator

def lambda_handler(event, context):
    validator = EnvValidator()
    
    # Get file content from event
    file_content = event.get('file_content', '')
    lines = file_content.split('\n')
    
    # Validate
    env_vars = validator._parse_env_file(lines)
    validator._validate_format(lines)
    
    return {
        'statusCode': 200,
        'body': json.dumps({
            'errors': validator.errors,
            'warnings': validator.warnings
        })
    }
```

Deploy with SAM or Serverless Framework.

### Kubernetes

Create `k8s-deployment.yaml`:
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: env-validator
spec:
  replicas: 1
  selector:
    matchLabels:
      app: env-validator
  template:
    metadata:
      labels:
        app: env-validator
    spec:
      containers:
      - name: env-validator
        image: env-validator:latest
        command: ["sleep", "infinity"]  # Keep container running
        volumeMounts:
        - name: config-volume
          mountPath: /app/configs
      volumes:
      - name: config-volume
        configMap:
          name: env-configs
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: env-configs
data:
  .env: |
    APP_NAME=k8s-app
    DATABASE_URL=${aws:secretsmanager:prod/db/url}
```

### CI/CD Integration

#### GitHub Actions
```yaml
- name: Validate Environment
  run: |
    pip install env-validator[cloud]
    env-validator validate --file .env.production --type web-app
    env-validator security-scan --file .env.production
```

#### Jenkins
```groovy
pipeline {
    agent any
    stages {
        stage('Validate Env') {
            steps {
                sh 'pip install env-validator[cloud]'
                sh 'env-validator validate --file .env.${ENVIRONMENT} --type ${APP_TYPE}'
            }
        }
    }
}
```

## Cloud Provider Setup

### AWS
```bash
# Install AWS CLI and configure
aws configure

# Set permissions for Secrets Manager
aws iam attach-role-policy \
  --role-name MyRole \
  --policy-arn arn:aws:iam::aws:policy/SecretsManagerReadWrite
```

### Azure
```bash
# Login to Azure
az login

# Set Key Vault permissions
az keyvault set-policy \
  --name MyKeyVault \
  --object-id <user-object-id> \
  --secret-permissions get list set
```

### GCP
```bash
# Authenticate
gcloud auth application-default login

# Enable Secret Manager API
gcloud services enable secretmanager.googleapis.com
```

## Production Considerations

### Security
- Use IAM roles instead of access keys where possible
- Rotate secrets regularly
- Monitor secret access logs
- Use least privilege principle

### Performance
- Cache frequently accessed secrets
- Use regional endpoints
- Implement circuit breakers for cloud services

### Monitoring
- Set up CloudWatch/Stackdriver for AWS/GCP
- Monitor secret access patterns
- Alert on validation failures

### Backup
- Export secrets for disaster recovery
- Version control your env templates
- Test secret restoration procedures

"""
Cloud secret management integration.
"""

import json
import os
from typing import Dict, List
from .config import Config

# Cloud provider imports (optional dependencies)
try:
    import boto3  # type: ignore[import-untyped]
    from botocore.exceptions import ClientError, NoCredentialsError  # type: ignore[import-untyped]
    AWS_AVAILABLE = True
except ImportError:
    AWS_AVAILABLE = False

try:
    from azure.keyvault.secrets import SecretClient  # type: ignore[import-untyped]
    from azure.identity import DefaultAzureCredential  # type: ignore[import-untyped]
    AZURE_AVAILABLE = True
except ImportError:
    AZURE_AVAILABLE = False

try:
    from google.cloud import secretmanager  # type: ignore[import-untyped]
    GCP_AVAILABLE = True
except ImportError:
    GCP_AVAILABLE = False


class CloudSecretsManager:
    """Manages integration with cloud secret management services."""
    
    def __init__(self, config: Config = None):
        self.errors = []
        self.config = config or Config()
        
    def pull_from_aws(self, secret_names: List[str], region: str = None) -> Dict[str, str]:
        """Pull secrets from AWS Secrets Manager."""
        if not AWS_AVAILABLE:
            self.errors.append("AWS SDK (boto3) not installed. Run: pip install boto3")
            return {}
        
        # Use config defaults
        aws_config = self.config.get_aws_config()
        region = region or aws_config.get('default_region', 'us-east-1')
        profile = aws_config.get('profile')
            
        secrets = {}
        try:
            session = boto3.Session(profile_name=profile) if profile else boto3.Session()
            client = session.client('secretsmanager', region_name=region)
            
            for secret_name in secret_names:
                try:
                    response = client.get_secret_value(SecretId=secret_name)
                    secret_value = response['SecretString']
                    
                    # Handle JSON secrets
                    try:
                        secret_json = json.loads(secret_value)
                        if isinstance(secret_json, dict):
                            secrets.update(secret_json)
                        else:
                            secrets[secret_name] = secret_value
                    except json.JSONDecodeError:
                        secrets[secret_name] = secret_value
                        
                except ClientError as e:
                    self.errors.append(f"Failed to retrieve secret '{secret_name}': {e}")
                    
        except NoCredentialsError:
            self.errors.append("AWS credentials not configured. Use 'aws configure' or set environment variables.")
        except Exception as e:
            self.errors.append(f"AWS connection error: {e}")
            
        return secrets
        
    def push_to_aws(self, env_vars: Dict[str, str], secret_name: str, region: str = None) -> bool:
        """Push environment variables to AWS Secrets Manager."""
        if not AWS_AVAILABLE:
            self.errors.append("AWS SDK (boto3) not installed. Run: pip install boto3")
            return False
        
        # Use config defaults
        aws_config = self.config.get_aws_config()
        region = region or aws_config.get('default_region', 'us-east-1')
        profile = aws_config.get('profile')
            
        try:
            session = boto3.Session(profile_name=profile) if profile else boto3.Session()
            client = session.client('secretsmanager', region_name=region)
            secret_value = json.dumps(env_vars)
            
            try:
                # Try to update existing secret
                client.update_secret(SecretId=secret_name, SecretString=secret_value)
            except ClientError as e:
                if e.response['Error']['Code'] == 'ResourceNotFoundException':
                    # Create new secret if it doesn't exist
                    client.create_secret(Name=secret_name, SecretString=secret_value)
                else:
                    raise e
                    
            return True
            
        except Exception as e:
            self.errors.append(f"Failed to push to AWS: {e}")
            return False
            
    def pull_from_azure(self, vault_url: str, secret_names: List[str]) -> Dict[str, str]:
        """Pull secrets from Azure Key Vault."""
        if not AZURE_AVAILABLE:
            self.errors.append("Azure SDK not installed. Run: pip install azure-keyvault-secrets azure-identity")
            return {}
            
        secrets = {}
        try:
            credential = DefaultAzureCredential()
            client = SecretClient(vault_url=vault_url, credential=credential)
            
            for secret_name in secret_names:
                try:
                    secret = client.get_secret(secret_name)
                    secrets[secret_name] = secret.value
                except Exception as e:
                    self.errors.append(f"Failed to retrieve Azure secret '{secret_name}': {e}")
                    
        except Exception as e:
            self.errors.append(f"Azure connection error: {e}")
            
        return secrets
        
    def pull_from_gcp(self, project_id: str, secret_names: List[str]) -> Dict[str, str]:
        """Pull secrets from Google Cloud Secret Manager."""
        if not GCP_AVAILABLE:
            self.errors.append("GCP SDK not installed. Run: pip install google-cloud-secret-manager")
            return {}
            
        secrets = {}
        try:
            client = secretmanager.SecretManagerServiceClient()
            
            for secret_name in secret_names:
                try:
                    name = f"projects/{project_id}/secrets/{secret_name}/versions/latest"
                    response = client.access_secret_version(request={"name": name})
                    secret_value = response.payload.data.decode("UTF-8")
                    secrets[secret_name] = secret_value
                except Exception as e:
                    self.errors.append(f"Failed to retrieve GCP secret '{secret_name}': {e}")
                    
        except Exception as e:
            self.errors.append(f"GCP connection error: {e}")
            
        return secrets
        
    def compare_with_cloud(self, local_env: Dict[str, str], cloud_secrets: Dict[str, str]) -> Dict[str, List[str]]:
        """Compare local environment variables with cloud secrets."""
        comparison = {
            'missing_in_cloud': [],
            'missing_locally': [],
            'value_differences': [],
            'matches': []
        }
        
        # Find variables missing in cloud
        for key in local_env:
            if key not in cloud_secrets:
                comparison['missing_in_cloud'].append(key)
            elif local_env[key] != cloud_secrets[key]:
                comparison['value_differences'].append(f"{key}: local != cloud")
            else:
                comparison['matches'].append(key)
                
        # Find secrets missing locally
        for key in cloud_secrets:
            if key not in local_env:
                comparison['missing_locally'].append(key)
                
        return comparison
        
    def detect_cloud_references(self, env_vars: Dict[str, str]) -> Dict[str, List[str]]:
        """Detect cloud secret references in environment variables."""
        references = {
            'aws_secrets': [],
            'azure_keyvault': [],
            'gcp_secrets': [],
            'invalid_references': []
        }
        
        for key, value in env_vars.items():
            if not value:
                continue
                
            # AWS Secrets Manager references
            if value.startswith('${aws:secretsmanager:'):
                if value.endswith('}'):
                    references['aws_secrets'].append(f"{key} -> {value}")
                else:
                    references['invalid_references'].append(f"{key}: Invalid AWS reference format")
                    
            # Azure Key Vault references
            elif value.startswith('${azure:keyvault:'):
                if value.endswith('}'):
                    references['azure_keyvault'].append(f"{key} -> {value}")
                else:
                    references['invalid_references'].append(f"{key}: Invalid Azure reference format")
                    
            # GCP Secret Manager references
            elif value.startswith('${gcp:secretmanager:'):
                if value.endswith('}'):
                    references['gcp_secrets'].append(f"{key} -> {value}")
                else:
                    references['invalid_references'].append(f"{key}: Invalid GCP reference format")
                    
        return references

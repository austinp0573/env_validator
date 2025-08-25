"""
Core validation logic for environment files.
"""

import os
import re
from typing import Dict, List, Optional


class EnvValidator:
    """Validates and generates .env files."""
    
    # Common sensitive keywords that shouldn't be in plain text
    SENSITIVE_KEYWORDS = [
        'password', 'passwd', 'secret', 'key', 'token', 'auth', 'api_key',
        'private_key', 'access_key', 'secret_key', 'client_secret',
        'jwt_secret', 'session_secret', 'encryption_key', 'salt'
    ]
    
    # Environment-specific validation rules
    VALIDATION_RULES = {
        'web-app': {
            'required': ['APP_NAME', 'APP_ENV', 'DATABASE_URL', 'SECRET_KEY'],
            'optional': ['DEBUG', 'LOG_LEVEL', 'PORT'],
            'format_rules': {
                'DATABASE_URL': r'^(postgresql|mysql|sqlite)://.+',
                'PORT': r'^\d+$',
                'DEBUG': r'^(true|false)$'
            }
        },
        'microservice': {
            'required': ['SERVICE_NAME', 'SERVICE_PORT', 'DATABASE_URL'],
            'optional': ['LOG_LEVEL', 'METRICS_PORT', 'HEALTH_CHECK_PATH'],
            'format_rules': {
                'SERVICE_PORT': r'^\d+$',
                'METRICS_PORT': r'^\d+$',
                'DATABASE_URL': r'^(postgresql|mysql|redis)://.+'
            }
        },
        'api': {
            'required': ['API_KEY', 'API_BASE_URL', 'DATABASE_URL'],
            'optional': ['RATE_LIMIT', 'TIMEOUT', 'RETRY_COUNT'],
            'format_rules': {
                'API_BASE_URL': r'^https?://.+',
                'RATE_LIMIT': r'^\d+$',
                'TIMEOUT': r'^\d+$'
            }
        }
    }

    def __init__(self):
        self.errors = []
        self.warnings = []
        
    def validate_file(self, file_path: str, env_type: Optional[str] = None) -> bool:
        """Validate an existing .env file."""
        self.errors = []
        self.warnings = []
        
        if not os.path.exists(file_path):
            self.errors.append(f"File {file_path} does not exist")
            return False
            
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
        except Exception as e:
            self.errors.append(f"Failed to read file {file_path}: {e}")
            return False
            
        env_vars = self._parse_env_file(lines)
        
        # Basic format validation
        self._validate_format(lines)
        
        # Environment-specific validation
        if env_type and env_type in self.VALIDATION_RULES:
            self._validate_environment_rules(env_vars, env_type)
            
        return len(self.errors) == 0
        
    def security_scan(self, file_path: str) -> Dict[str, List[str]]:
        """Perform security scan on .env file."""
        issues = {
            'potential_secrets': [],
            'weak_values': [],
            'suspicious_patterns': []
        }
        
        if not os.path.exists(file_path):
            issues['potential_secrets'].append(f"File {file_path} does not exist")
            return issues
            
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
        except Exception as e:
            issues['potential_secrets'].append(f"Failed to read file: {e}")
            return issues
            
        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
                
            if '=' in line:
                key, value = line.split('=', 1)
                key = key.strip()
                value = value.strip().strip('"\'')
                
                # Check for sensitive keywords in plain text
                if any(keyword in key.lower() for keyword in self.SENSITIVE_KEYWORDS):
                    if value and not self._looks_like_encrypted(value):
                        issues['potential_secrets'].append(
                            f"Line {line_num}: {key} appears to contain a plain text secret"
                        )
                
                # Check for weak values
                if any(keyword in key.lower() for keyword in ['password', 'secret', 'key']):
                    if value in ['', 'password', '123456', 'admin', 'test']:
                        issues['weak_values'].append(
                            f"Line {line_num}: {key} has a weak or default value"
                        )
                
                # Check for suspicious patterns
                if re.search(r'(localhost|127\.0\.0\.1)', value):
                    issues['suspicious_patterns'].append(
                        f"Line {line_num}: {key} contains localhost/development values"
                    )
                    
        return issues
        
    def validate_cloud_references(self, file_path: str) -> Dict[str, List[str]]:
        """Validate cloud secret references in .env file."""
        validation_results = {
            'valid_references': [],
            'invalid_references': [],
            'mixed_approaches': []
        }
        
        if not os.path.exists(file_path):
            validation_results['invalid_references'].append(f"File {file_path} does not exist")
            return validation_results
            
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
        except Exception as e:
            validation_results['invalid_references'].append(f"Failed to read file: {e}")
            return validation_results
            
        env_vars = self._parse_env_file(lines)
        
        # Import here to avoid circular import
        from .cloud import CloudSecretsManager
        cloud_manager = CloudSecretsManager()
        cloud_refs = cloud_manager.detect_cloud_references(env_vars)
        
        # Validate reference formats
        for aws_ref in cloud_refs['aws_secrets']:
            if self._validate_aws_reference(aws_ref.split(' -> ')[1]):
                validation_results['valid_references'].append(aws_ref)
            else:
                validation_results['invalid_references'].append(f"Invalid AWS reference: {aws_ref}")
                
        for azure_ref in cloud_refs['azure_keyvault']:
            if self._validate_azure_reference(azure_ref.split(' -> ')[1]):
                validation_results['valid_references'].append(azure_ref)
            else:
                validation_results['invalid_references'].append(f"Invalid Azure reference: {azure_ref}")
                
        for gcp_ref in cloud_refs['gcp_secrets']:
            if self._validate_gcp_reference(gcp_ref.split(' -> ')[1]):
                validation_results['valid_references'].append(gcp_ref)
            else:
                validation_results['invalid_references'].append(f"Invalid GCP reference: {gcp_ref}")
                
        # Add any existing invalid references
        validation_results['invalid_references'].extend(cloud_refs['invalid_references'])
        
        # Check for mixed approaches
        sensitive_vars = [k for k in env_vars.keys() if any(kw in k.lower() for kw in self.SENSITIVE_KEYWORDS)]
        cloud_var_keys = set()
        for ref in (cloud_refs['aws_secrets'] + cloud_refs['azure_keyvault'] + cloud_refs['gcp_secrets']):
            cloud_var_keys.add(ref.split(' -> ')[0])
            
        plain_text_sensitive = [k for k in sensitive_vars if k not in cloud_var_keys and env_vars[k]]
        
        if len(cloud_var_keys) > 0 and len(plain_text_sensitive) > 0:
            validation_results['mixed_approaches'].append(
                f"Mixed approach detected: {len(cloud_var_keys)} cloud references, "
                f"{len(plain_text_sensitive)} plain text secrets"
            )
            
        return validation_results
        
    def _validate_aws_reference(self, reference: str) -> bool:
        """Validate AWS Secrets Manager reference format."""
        pattern = r'^\$\{aws:secretsmanager:[a-zA-Z0-9/_\-\.]+\}$'
        return bool(re.match(pattern, reference))
        
    def _validate_azure_reference(self, reference: str) -> bool:
        """Validate Azure Key Vault reference format."""
        pattern = r'^\$\{azure:keyvault:[a-zA-Z0-9\-]+\}$'
        return bool(re.match(pattern, reference))
        
    def _validate_gcp_reference(self, reference: str) -> bool:
        """Validate GCP Secret Manager reference format."""
        pattern = r'^\$\{gcp:secretmanager:[a-zA-Z0-9/_\-\.]+\}$'
        return bool(re.match(pattern, reference))
        
    def generate_template(self, template_type: str, output_path: str) -> bool:
        """Generate a template .env file."""
        if template_type not in self.VALIDATION_RULES:
            self.errors.append(f"Unknown template type: {template_type}")
            return False
            
        template_content = self._generate_template_content(template_type)
        
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(template_content)
            return True
        except Exception as e:
            self.errors.append(f"Failed to write template to {output_path}: {e}")
            return False
            
    def _parse_env_file(self, lines: List[str]) -> Dict[str, str]:
        """Parse .env file lines into key-value pairs."""
        env_vars = {}
        for line in lines:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                key, value = line.split('=', 1)
                env_vars[key.strip()] = value.strip().strip('"\'')
        return env_vars
        
    def _validate_format(self, lines: List[str]) -> None:
        """Validate basic format of .env file."""
        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
                
            if '=' not in line:
                self.errors.append(f"Line {line_num}: Invalid format, missing '=' separator")
                continue
                
            key, value = line.split('=', 1)
            key = key.strip()
            
            # Validate key format
            if not re.match(r'^[A-Z][A-Z0-9_]*$', key):
                self.warnings.append(
                    f"Line {line_num}: Key '{key}' should be UPPERCASE with underscores"
                )
                
            # Check for spaces around =
            if line.count('=') > 1 and '=' in value:
                self.warnings.append(
                    f"Line {line_num}: Multiple '=' signs found, ensure proper quoting"
                )
                
    def _validate_environment_rules(self, env_vars: Dict[str, str], env_type: str) -> None:
        """Validate environment-specific rules."""
        rules = self.VALIDATION_RULES[env_type]
        
        # Check required variables
        for required_var in rules['required']:
            if required_var not in env_vars:
                self.errors.append(f"Missing required variable: {required_var}")
            elif not env_vars[required_var]:
                self.errors.append(f"Required variable {required_var} is empty")
                
        # Check format rules
        for var, pattern in rules.get('format_rules', {}).items():
            if var in env_vars and env_vars[var]:
                if not re.match(pattern, env_vars[var], re.IGNORECASE):
                    self.errors.append(
                        f"Variable {var} does not match expected format: {pattern}"
                    )
                    
    def _looks_like_encrypted(self, value: str) -> bool:
        """Check if a value looks like it might be encrypted/encoded."""
        if len(value) > 20 and any([
            # Base64-like
            re.match(r'^[A-Za-z0-9+/]+=*$', value),
            # Hex-like
            re.match(r'^[a-fA-F0-9]+$', value) and len(value) >= 32,
            # JWT-like
            value.count('.') == 2,
            # Hash-like
            len(value) in [32, 40, 64, 128] and re.match(r'^[a-fA-F0-9]+$', value)
        ]):
            return True
        return False
        
    def _generate_template_content(self, template_type: str) -> str:
        """Generate template content for specified type."""
        rules = self.VALIDATION_RULES[template_type]
        
        content = f"""# {template_type.upper()} Environment Configuration
# Generated by env-validator
# Copy to .env and replace values

"""
        
        # Add required variables
        content += "# Required Variables\n"
        for var in rules['required']:
            example_value = self._get_example_value(var)
            content += f"{var}={example_value}\n"
            
        content += "\n# Optional Variables\n"
        for var in rules.get('optional', []):
            example_value = self._get_example_value(var)
            content += f"# {var}={example_value}\n"
            
        return content
        
    def _get_example_value(self, var_name: str) -> str:
        """Get example value for a variable."""
        examples = {
            'APP_NAME': 'my-awesome-app',
            'APP_ENV': 'production',
            'SERVICE_NAME': 'user-service',
            'DATABASE_URL': 'postgresql://user:password@localhost:5432/dbname',
            'SECRET_KEY': 'your-secret-key-here-use-strong-random-value',
            'API_KEY': 'your-api-key-here',
            'API_BASE_URL': 'https://api.example.com',
            'PORT': '8000',
            'SERVICE_PORT': '3000',
            'METRICS_PORT': '9090',
            'DEBUG': 'false',
            'LOG_LEVEL': 'INFO',
            'RATE_LIMIT': '100',
            'TIMEOUT': '30',
            'RETRY_COUNT': '3',
            'HEALTH_CHECK_PATH': '/health'
        }
        return examples.get(var_name, 'your-value-here')

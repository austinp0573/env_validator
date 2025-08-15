#!/usr/bin/env python3
"""
Environment file validator and template generator.
"""

import argparse
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import json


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
        """
        Validate an existing .env file.
        
        Args:
            file_path: Path to the .env file
            env_type: Optional environment type for specific validation rules
            
        Returns:
            bool: True if validation passes, False otherwise
        """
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
        """
        Perform security scan on .env file.
        
        Args:
            file_path: Path to the .env file
            
        Returns:
            Dict containing security issues found
        """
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
        
    def generate_template(self, template_type: str, output_path: str) -> bool:
        """
        Generate a template .env file.
        
        Args:
            template_type: Type of template to generate
            output_path: Path where template should be saved
            
        Returns:
            bool: True if generation successful, False otherwise
        """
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
        # Simple heuristics for encrypted/encoded values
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


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description='Environment file validator and generator',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python env_validator.py validate --file .env
  python env_validator.py validate --file .env --type web-app
  python env_validator.py generate --template web-app --output .env.example
  python env_validator.py security-scan --file .env
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Validate command
    validate_parser = subparsers.add_parser('validate', help='Validate .env file')
    validate_parser.add_argument('--file', required=True, help='Path to .env file')
    validate_parser.add_argument('--type', choices=['web-app', 'microservice', 'api'],
                                help='Environment type for specific validation rules')
    
    # Generate command
    generate_parser = subparsers.add_parser('generate', help='Generate .env template')
    generate_parser.add_argument('--template', required=True,
                                choices=['web-app', 'microservice', 'api'],
                                help='Template type to generate')
    generate_parser.add_argument('--output', required=True,
                                help='Output file path')
    
    # Security scan command
    security_parser = subparsers.add_parser('security-scan', help='Scan for security issues')
    security_parser.add_argument('--file', required=True, help='Path to .env file')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return 1
        
    validator = EnvValidator()
    
    if args.command == 'validate':
        print(f"Validating {args.file}...")
        success = validator.validate_file(args.file, args.type)
        
        if validator.warnings:
            print("\n Warnings:")
            for warning in validator.warnings:
                print(f"  - {warning}")
                
        if validator.errors:
            print("\n Errors:")
            for error in validator.errors:
                print(f"  - {error}")
            return 1
        else:
            print("Validation passed!")
            return 0
            
    elif args.command == 'generate':
        print(f"Generating {args.template} template...")
        success = validator.generate_template(args.template, args.output)
        
        if success:
            print(f"Template generated: {args.output}")
            return 0
        else:
            print("Failed to generate template:")
            for error in validator.errors:
                print(f"  - {error}")
            return 1
            
    elif args.command == 'security-scan':
        print(f"Scanning {args.file} for security issues...")
        issues = validator.security_scan(args.file)
        
        total_issues = sum(len(issue_list) for issue_list in issues.values())
        
        if total_issues == 0:
            print("No security issues found!")
            return 0
        else:
            print(f"Found {total_issues} potential security issues:")
            
            for category, issue_list in issues.items():
                if issue_list:
                    print(f"\n{category.replace('_', ' ').title()}:")
                    for issue in issue_list:
                        print(f"  - {issue}")
            
            print("\n💡 Recommendations:")
            print("  - Use environment-specific values, not hardcoded localhost")
            print("  - Use strong, randomly generated secrets")
            print("  - Consider using a secrets management service")
            print("  - Never commit .env files to version control")
            
            return 0


if __name__ == '__main__':
    sys.exit(main())

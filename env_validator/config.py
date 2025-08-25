"""
Configuration management for env-validator.
"""

import os
import json
from typing import Dict, Any, Optional
from pathlib import Path


class Config:
    """Configuration management for cloud providers and validation rules."""
    
    def __init__(self, config_file: Optional[str] = None):
        self.config_file = config_file or self._find_config_file()
        self.data = self._load_config()
    
    def _find_config_file(self) -> Optional[str]:
        """Find configuration file in standard locations."""
        possible_locations = [
            '.env-validator.json',
            '~/.env-validator/config.json',
            '/etc/env-validator/config.json'
        ]
        
        for location in possible_locations:
            path = Path(location).expanduser()
            if path.exists():
                return str(path)
        return None
    
    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from file or return defaults."""
        if not self.config_file or not os.path.exists(self.config_file):
            return self._default_config()
        
        try:
            with open(self.config_file, 'r') as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            return self._default_config()
    
    def _default_config(self) -> Dict[str, Any]:
        """Return default configuration."""
        return {
            "aws": {
                "default_region": "us-east-1",
                "profile": os.getenv("AWS_PROFILE", "default"),
                "secret_prefix": "env-validator/"
            },
            "azure": {
                "subscription_id": os.getenv("AZURE_SUBSCRIPTION_ID"),
                "tenant_id": os.getenv("AZURE_TENANT_ID"),
                "resource_group": "env-validator-rg"
            },
            "gcp": {
                "project_id": os.getenv("GOOGLE_CLOUD_PROJECT"),
                "region": "us-central1"
            },
            "validation": {
                "strict_mode": False,
                "allow_localhost": True,
                "require_https": False,
                "custom_rules": {}
            },
            "security": {
                "scan_enabled": True,
                "fail_on_secrets": False,
                "whitelist_patterns": [],
                "require_encryption": False
            }
        }
    
    def get_aws_config(self) -> Dict[str, Any]:
        """Get AWS-specific configuration."""
        return self.data.get("aws", {})
    
    def get_azure_config(self) -> Dict[str, Any]:
        """Get Azure-specific configuration."""
        return self.data.get("azure", {})
    
    def get_gcp_config(self) -> Dict[str, Any]:
        """Get GCP-specific configuration."""
        return self.data.get("gcp", {})
    
    def get_validation_config(self) -> Dict[str, Any]:
        """Get validation configuration."""
        return self.data.get("validation", {})
    
    def get_security_config(self) -> Dict[str, Any]:
        """Get security configuration."""
        return self.data.get("security", {})
    
    def save_config(self) -> bool:
        """Save current configuration to file."""
        if not self.config_file:
            self.config_file = os.path.expanduser("~/.env-validator/config.json")
            os.makedirs(os.path.dirname(self.config_file), exist_ok=True)
        
        try:
            with open(self.config_file, 'w') as f:
                json.dump(self.data, f, indent=2)
            return True
        except IOError:
            return False

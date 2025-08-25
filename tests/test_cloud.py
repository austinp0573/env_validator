"""Tests for the CloudSecretsManager class."""

import pytest
from unittest.mock import Mock, patch
from env_validator.cloud import CloudSecretsManager


class TestCloudSecretsManager:
    
    def setup_method(self):
        self.cloud_manager = CloudSecretsManager()
    
    def test_detect_cloud_references(self):
        """Test detection of cloud secret references."""
        env_vars = {
            "AWS_SECRET": "${aws:secretsmanager:prod/api/key}",
            "AZURE_SECRET": "${azure:keyvault:api-key}",
            "GCP_SECRET": "${gcp:secretmanager:jwt-secret}",
            "PLAIN_VALUE": "not_a_reference",
            "INVALID_AWS": "${aws:secretsmanager:invalid",  # missing closing brace
        }
        
        references = self.cloud_manager.detect_cloud_references(env_vars)
        
        assert len(references['aws_secrets']) == 1
        assert len(references['azure_keyvault']) == 1
        assert len(references['gcp_secrets']) == 1
        assert len(references['invalid_references']) == 1
    
    def test_compare_with_cloud(self):
        """Test comparison of local vs cloud environments."""
        local_env = {
            "KEY1": "value1",
            "KEY2": "value2", 
            "LOCAL_ONLY": "local_value"
        }
        
        cloud_secrets = {
            "KEY1": "value1",  # match
            "KEY2": "different_value",  # difference
            "CLOUD_ONLY": "cloud_value"
        }
        
        comparison = self.cloud_manager.compare_with_cloud(local_env, cloud_secrets)
        
        assert len(comparison['matches']) == 1
        assert len(comparison['value_differences']) == 1
        assert len(comparison['missing_in_cloud']) == 1
        assert len(comparison['missing_locally']) == 1
    
    @patch('env_validator.cloud.AWS_AVAILABLE', False)
    def test_aws_unavailable(self):
        """Test behavior when AWS SDK is not available."""
        secrets = self.cloud_manager.pull_from_aws(['test-secret'])
        
        assert secrets == {}
        assert len(self.cloud_manager.errors) == 1
        assert "boto3" in self.cloud_manager.errors[0]
    
    @patch('env_validator.cloud.AZURE_AVAILABLE', False)
    def test_azure_unavailable(self):
        """Test behavior when Azure SDK is not available."""
        secrets = self.cloud_manager.pull_from_azure('https://vault.vault.azure.net/', ['test-secret'])
        
        assert secrets == {}
        assert len(self.cloud_manager.errors) == 1
        assert "Azure SDK" in self.cloud_manager.errors[0]
    
    @patch('env_validator.cloud.GCP_AVAILABLE', False)
    def test_gcp_unavailable(self):
        """Test behavior when GCP SDK is not available."""
        secrets = self.cloud_manager.pull_from_gcp('test-project', ['test-secret'])
        
        assert secrets == {}
        assert len(self.cloud_manager.errors) == 1
        assert "GCP SDK" in self.cloud_manager.errors[0]

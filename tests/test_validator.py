"""Tests for the EnvValidator class."""

import tempfile
import os
import pytest
from env_validator.validator import EnvValidator


class TestEnvValidator:
    
    def setup_method(self):
        self.validator = EnvValidator()
    
    def test_parse_env_file(self):
        """Test parsing of environment file lines."""
        lines = [
            "KEY1=value1",
            "# Comment line",
            "KEY2=value2",
            "",
            "KEY3=value with spaces"
        ]
        result = self.validator._parse_env_file(lines)
        
        assert result == {
            "KEY1": "value1",
            "KEY2": "value2", 
            "KEY3": "value with spaces"
        }
    
    def test_validate_format(self):
        """Test format validation."""
        lines = [
            "VALID_KEY=value",
            "invalid_key=value",  # should trigger warning
            "MISSING_EQUALS",     # should trigger error
        ]
        
        self.validator._validate_format(lines)
        
        assert len(self.validator.errors) == 1
        assert len(self.validator.warnings) == 1
        assert "missing '=' separator" in self.validator.errors[0]
        assert "should be UPPERCASE" in self.validator.warnings[0]
    
    def test_validate_environment_rules(self):
        """Test environment-specific validation."""
        env_vars = {
            "APP_NAME": "test-app",
            "APP_ENV": "production",
            # Missing DATABASE_URL and SECRET_KEY
        }
        
        self.validator._validate_environment_rules(env_vars, "web-app")
        
        assert len(self.validator.errors) == 2
        assert any("DATABASE_URL" in error for error in self.validator.errors)
        assert any("SECRET_KEY" in error for error in self.validator.errors)
    
    def test_security_scan(self):
        """Test security scanning functionality."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.env') as f:
            f.write("API_KEY=plain_secret\n")
            f.write("DATABASE_URL=localhost:5432\n")
            f.write("PASSWORD=password\n")
            temp_file = f.name
        
        try:
            issues = self.validator.security_scan(temp_file)
            
            assert len(issues['potential_secrets']) >= 1
            assert len(issues['suspicious_patterns']) >= 1
            assert len(issues['weak_values']) >= 1
        finally:
            os.unlink(temp_file)
    
    def test_looks_like_encrypted(self):
        """Test encrypted value detection."""
        # These should be detected as encrypted
        assert self.validator._looks_like_encrypted("YWJjZGVmZ2hpamtsbW5vcA==")  # base64
        assert self.validator._looks_like_encrypted("a1b2c3d4e5f6789012345678901234567890abcd")  # hex hash
        
        # These should not
        assert not self.validator._looks_like_encrypted("password")
        assert not self.validator._looks_like_encrypted("short")
    
    def test_generate_template(self):
        """Test template generation."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.env') as f:
            temp_file = f.name
        
        try:
            success = self.validator.generate_template("web-app", temp_file)
            assert success
            
            with open(temp_file, 'r') as f:
                content = f.read()
                assert "APP_NAME" in content
                assert "DATABASE_URL" in content
                assert "SECRET_KEY" in content
        finally:
            os.unlink(temp_file)

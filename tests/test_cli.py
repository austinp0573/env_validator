"""Tests for the CLI interface."""

import tempfile
import os
from unittest.mock import patch
import pytest
from env_validator.cli import main


class TestCLI:
    
    def test_help_command(self):
        """Test help command."""
        with patch('sys.argv', ['env-validator', '--help']):
            with pytest.raises(SystemExit) as exc_info:
                main()
            assert exc_info.value.code == 0
    
    def test_validate_command(self):
        """Test validate command with valid file."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.env') as f:
            f.write("APP_NAME=test-app\n")
            f.write("APP_ENV=production\n")
            f.write("DATABASE_URL=postgresql://user:pass@localhost:5432/db\n")
            f.write("SECRET_KEY=very-long-secret-key-here\n")
            temp_file = f.name
        
        try:
            with patch('sys.argv', ['env-validator', 'validate', '--file', temp_file, '--type', 'web-app']):
                result = main()
                assert result == 0
        finally:
            os.unlink(temp_file)
    
    def test_validate_missing_file(self):
        """Test validate command with missing file."""
        with patch('sys.argv', ['env-validator', 'validate', '--file', 'nonexistent.env']):
            result = main()
            assert result == 1
    
    def test_generate_command(self):
        """Test generate command."""
        with tempfile.NamedTemporaryFile(delete=False, suffix='.env') as f:
            temp_file = f.name
        
        try:
            with patch('sys.argv', ['env-validator', 'generate', '--template', 'web-app', '--output', temp_file]):
                result = main()
                assert result == 0
                
                # Check that file was created and has content
                with open(temp_file, 'r') as f:
                    content = f.read()
                    assert 'APP_NAME' in content
        finally:
            os.unlink(temp_file)
    
    def test_security_scan_command(self):
        """Test security scan command."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.env') as f:
            f.write("API_KEY=plain_secret\n")
            f.write("PASSWORD=password\n")
            temp_file = f.name
        
        try:
            with patch('sys.argv', ['env-validator', 'security-scan', '--file', temp_file]):
                result = main()
                assert result == 0  # Should complete successfully even with issues
        finally:
            os.unlink(temp_file)

#!/usr/bin/env python3
"""
CLI interface for env-validator.
"""

import argparse
import sys
from .validator import EnvValidator
from .cloud import CloudSecretsManager


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description='Environment file validator with cloud integration',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  env-validator validate --file .env --type web-app
  env-validator generate --template web-app --output .env.example
  env-validator security-scan --file .env
  env-validator sync-secrets --provider aws --secrets prod/api/secret --output .env.prod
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
    
    # Cloud secrets sync command
    sync_parser = subparsers.add_parser('sync-secrets', help='Sync secrets with cloud providers')
    sync_parser.add_argument('--provider', required=True, choices=['aws', 'azure', 'gcp'],
                            help='Cloud provider to sync with')
    sync_parser.add_argument('--secrets', required=True, nargs='+',
                            help='Secret names to retrieve')
    sync_parser.add_argument('--output', required=True, help='Output .env file path')
    sync_parser.add_argument('--region', default='us-east-1',
                            help='AWS region (default: us-east-1)')
    sync_parser.add_argument('--vault-url', help='Azure Key Vault URL')
    sync_parser.add_argument('--project-id', help='GCP Project ID')
    
    # Push secrets to cloud command
    push_parser = subparsers.add_parser('push-secrets', help='Push .env secrets to cloud provider')
    push_parser.add_argument('--provider', required=True, choices=['aws', 'azure', 'gcp'],
                            help='Cloud provider to push to')
    push_parser.add_argument('--file', required=True, help='Path to .env file')
    push_parser.add_argument('--secret-name', required=True,
                            help='Name for the secret in cloud provider')
    push_parser.add_argument('--region', default='us-east-1',
                            help='AWS region (default: us-east-1)')
    
    # Compare secrets command
    compare_parser = subparsers.add_parser('compare-secrets', help='Compare local .env with cloud secrets')
    compare_parser.add_argument('--provider', required=True, choices=['aws', 'azure', 'gcp'],
                               help='Cloud provider to compare with')
    compare_parser.add_argument('--file', required=True, help='Path to .env file')
    compare_parser.add_argument('--secrets', required=True, nargs='+',
                               help='Secret names to compare')
    compare_parser.add_argument('--region', default='us-east-1',
                               help='AWS region (default: us-east-1)')
    compare_parser.add_argument('--vault-url', help='Azure Key Vault URL')
    compare_parser.add_argument('--project-id', help='GCP Project ID')
    
    # Cloud references validation command
    cloud_validate_parser = subparsers.add_parser('validate-cloud-refs', 
                                                 help='Validate cloud secret references')
    cloud_validate_parser.add_argument('--file', required=True, help='Path to .env file')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return 1
        
    validator = EnvValidator()
    
    if args.command == 'validate':
        print(f"Validating {args.file}...")
        success = validator.validate_file(args.file, args.type)
        
        if validator.warnings:
            print("\n⚠️  Warnings:")
            for warning in validator.warnings:
                print(f"  - {warning}")
                
        if validator.errors:
            print("\n❌ Errors:")
            for error in validator.errors:
                print(f"  - {error}")
            return 1
        else:
            print("✅ Validation passed!")
            return 0
            
    elif args.command == 'generate':
        print(f"Generating {args.template} template...")
        success = validator.generate_template(args.template, args.output)
        
        if success:
            print(f"✅ Template generated: {args.output}")
            return 0
        else:
            print("❌ Failed to generate template:")
            for error in validator.errors:
                print(f"  - {error}")
            return 1
            
    elif args.command == 'security-scan':
        print(f"Scanning {args.file} for security issues...")
        issues = validator.security_scan(args.file)
        
        total_issues = sum(len(issue_list) for issue_list in issues.values())
        
        if total_issues == 0:
            print("✅ No security issues found!")
            return 0
        else:
            print(f"⚠️  Found {total_issues} potential security issues:")
            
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
            
    elif args.command == 'sync-secrets':
        print(f"Syncing secrets from {args.provider.upper()}...")
        cloud_manager = CloudSecretsManager()
        
        if args.provider == 'aws':
            secrets = cloud_manager.pull_from_aws(args.secrets, args.region)
        elif args.provider == 'azure':
            if not args.vault_url:
                print("❌ Azure Key Vault URL is required (--vault-url)")
                return 1
            secrets = cloud_manager.pull_from_azure(args.vault_url, args.secrets)
        elif args.provider == 'gcp':
            if not args.project_id:
                print("❌ GCP Project ID is required (--project-id)")
                return 1
            secrets = cloud_manager.pull_from_gcp(args.project_id, args.secrets)
            
        if cloud_manager.errors:
            print("❌ Errors occurred during sync:")
            for error in cloud_manager.errors:
                print(f"  - {error}")
            return 1
            
        if secrets:
            try:
                with open(args.output, 'w') as f:
                    f.write("# Secrets synced from " + args.provider.upper() + "\n")
                    f.write("# Generated by env-validator\n\n")
                    for key, value in secrets.items():
                        f.write(f"{key}={value}\n")
                        
                print(f"✅ Synced {len(secrets)} secrets to {args.output}")
                return 0
            except Exception as e:
                print(f"❌ Failed to write secrets file: {e}")
                return 1
        else:
            print("❌ No secrets retrieved")
            return 1
            
    elif args.command == 'push-secrets':
        print(f"Pushing secrets to {args.provider.upper()}...")
        cloud_manager = CloudSecretsManager()
        
        try:
            with open(args.file, 'r') as f:
                lines = f.readlines()
            env_vars = validator._parse_env_file(lines)
        except Exception as e:
            print(f"❌ Failed to read {args.file}: {e}")
            return 1
            
        if args.provider == 'aws':
            success = cloud_manager.push_to_aws(env_vars, args.secret_name, args.region)
        else:
            print(f"❌ Push to {args.provider} not yet implemented")
            return 1
            
        if cloud_manager.errors:
            print("❌ Errors occurred during push:")
            for error in cloud_manager.errors:
                print(f"  - {error}")
            return 1
            
        if success:
            print(f"✅ Successfully pushed {len(env_vars)} variables to {args.provider.upper()}")
            return 0
        else:
            print("❌ Failed to push secrets")
            return 1
            
    elif args.command == 'compare-secrets':
        print(f"Comparing local .env with {args.provider.upper()} secrets...")
        cloud_manager = CloudSecretsManager()
        
        try:
            with open(args.file, 'r') as f:
                lines = f.readlines()
            local_env = validator._parse_env_file(lines)
        except Exception as e:
            print(f"❌ Failed to read {args.file}: {e}")
            return 1
            
        if args.provider == 'aws':
            cloud_secrets = cloud_manager.pull_from_aws(args.secrets, args.region)
        elif args.provider == 'azure':
            if not args.vault_url:
                print("❌ Azure Key Vault URL is required (--vault-url)")
                return 1
            cloud_secrets = cloud_manager.pull_from_azure(args.vault_url, args.secrets)
        elif args.provider == 'gcp':
            if not args.project_id:
                print("❌ GCP Project ID is required (--project-id)")
                return 1
            cloud_secrets = cloud_manager.pull_from_gcp(args.project_id, args.secrets)
            
        if cloud_manager.errors:
            print("❌ Errors occurred during comparison:")
            for error in cloud_manager.errors:
                print(f"  - {error}")
            return 1
            
        comparison = cloud_manager.compare_with_cloud(local_env, cloud_secrets)
        
        print("📊 Comparison Results:")
        
        if comparison['matches']:
            print(f"\n✅ Matching ({len(comparison['matches'])}):")
            for match in comparison['matches']:
                print(f"  - {match}")
                
        if comparison['value_differences']:
            print(f"\n⚠️  Value Differences ({len(comparison['value_differences'])}):")
            for diff in comparison['value_differences']:
                print(f"  - {diff}")
                
        if comparison['missing_in_cloud']:
            print(f"\n🌥️  Missing in Cloud ({len(comparison['missing_in_cloud'])}):")
            for missing in comparison['missing_in_cloud']:
                print(f"  - {missing}")
                
        if comparison['missing_locally']:
            print(f"\n📱 Missing Locally ({len(comparison['missing_locally'])}):")
            for missing in comparison['missing_locally']:
                print(f"  - {missing}")
                
        return 0
        
    elif args.command == 'validate-cloud-refs':
        print(f"Validating cloud references in {args.file}...")
        cloud_validation = validator.validate_cloud_references(args.file)
        
        total_issues = len(cloud_validation['invalid_references']) + len(cloud_validation['mixed_approaches'])
        
        if cloud_validation['valid_references']:
            print(f"\n✅ Valid Cloud References ({len(cloud_validation['valid_references'])}):")
            for ref in cloud_validation['valid_references']:
                print(f"  - {ref}")
                
        if cloud_validation['invalid_references']:
            print(f"\n❌ Invalid Cloud References ({len(cloud_validation['invalid_references'])}):")
            for ref in cloud_validation['invalid_references']:
                print(f"  - {ref}")
                
        if cloud_validation['mixed_approaches']:
            print(f"\n⚠️  Mixed Approaches ({len(cloud_validation['mixed_approaches'])}):")
            for approach in cloud_validation['mixed_approaches']:
                print(f"  - {approach}")
                
        if total_issues == 0:
            print("✅ All cloud references are valid!")
            return 0
        else:
            print(f"\n💡 Cloud Security Recommendations:")
            print("  - Use consistent cloud secret management across all sensitive variables")
            print("  - Validate cloud reference formats before deployment")
            print("  - Consider using environment-specific secret paths")
            return 1


if __name__ == '__main__':
    sys.exit(main())

# -*- coding: utf-8 -*-
"""
pyADadmin - Active Directory Administration Tool
A collection of utilities for querying and managing Active Directory.
"""

import os
import sys
import argparse

try:
    import win32com.client  # provided by pywin32
except ImportError:
    sys.exit("pywin32 is required. Install it with: pip install pywin32")


# ==================== Shared Utility Functions ====================

def load_env(env_file=".env"):
    """Load environment variables from .env file"""
    if os.path.exists(env_file):
        with open(env_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    os.environ[key.strip()] = value.strip()


def parse_domain_mappings(mappings_str=""):
    """Parse DOMAIN_MAPPINGS from environment variable or string"""
    mappings = {}
    if not mappings_str:
        mappings_str = os.getenv("DOMAIN_MAPPINGS", "")
    
    if mappings_str:
        for mapping in mappings_str.split(";"):
            mapping = mapping.strip()
            if "=" in mapping:
                email_domain, ad_dn = mapping.split("=", 1)
                mappings[email_domain.strip().lower()] = ad_dn.strip()
    return mappings


def get_base_dn():
    """Get the default naming context (base DN) from RootDSE"""
    try:
        rootdse = win32com.client.GetObject("LDAP://RootDSE")
        return rootdse.Get("defaultNamingContext")
    except Exception as e:
        print(f"⚠ Failed to read RootDSE: {e}")
        return None


def ad_query(ldap_filter, attributes, base_dn=None, page_size=1000, timeout=30):
    """
    Generic AD query function that can be reused by all commands.
    
    Args:
        ldap_filter: LDAP filter string (e.g., "(&(objectClass=user)(mail=user@domain.com))")
        attributes: Comma-separated string of attributes to retrieve (e.g., "userPrincipalName,mail")
        base_dn: Base DN to search in (uses default domain if not specified)
        page_size: Number of results per page (default: 1000)
        timeout: Query timeout in seconds (default: 30)
    
    Returns:
        List of dictionaries containing the requested attributes for each result.
        Returns empty list if no results or error occurs.
    
    Example:
        results = ad_query(
            ldap_filter="(&(objectClass=user)(mail=user@example.com))",
            attributes="userPrincipalName,distinguishedName,mail"
        )
    """
    conn = win32com.client.Dispatch("ADODB.Connection")
    conn.Provider = "ADsDSOObject"
    # Empty Open uses current user security context (SSPI)
    conn.Open("Active Directory Provider")

    cmd = win32com.client.Dispatch("ADODB.Command")
    cmd.ActiveConnection = conn

    # Build ADSI search path using LDAP
    if not base_dn:
        base_dn = get_base_dn()
        if not base_dn:
            return []
    
    search_base = f"LDAP://{base_dn}"

    # Build command text
    cmd.CommandText = f"<{search_base}>;{ldap_filter};{attributes};subtree"

    # Configure paging and timeout
    cmd.Properties["Page Size"] = page_size
    cmd.Properties["Timeout"] = timeout
    cmd.Properties["Cache Results"] = False
    cmd.Properties["Chase referrals"] = 96  # ADS_CHASE_REFERRALS_ALWAYS (0x60)

    try:
        rs, _ = cmd.Execute()
    except Exception as e:
        print(f"⚠ AD query failed: {e}")
        return []

    results = []
    attr_list = [attr.strip() for attr in attributes.split(",")]
    
    while not rs.EOF:
        record = {}
        for attr in attr_list:
            try:
                value = rs.Fields(attr).Value
                record[attr] = value if value is not None else ""
            except Exception:
                record[attr] = ""
        results.append(record)
        rs.MoveNext()

    return results


# ==================== Main CLI ====================


def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(
        prog="pyadadmin",
        description="Active Directory Administration Tool",
        epilog="Use 'pyadadmin <command> --help' for more information on a command."
    )
    
    subparsers = parser.add_subparsers(
        title="Available commands",
        dest="command",
        help="Command to execute"
    )
    
    # mail2upns command
    mail2upns_parser = subparsers.add_parser(
        "mail2upns",
        help="Query AD for UPN using email addresses",
        description="Convert email addresses to userPrincipalNames by querying Active Directory"
    )
    mail2upns_parser.add_argument(
        "-i", "--input",
        default="emails.txt",
        help="Input file with email addresses (one per line). Default: emails.txt"
    )
    mail2upns_parser.add_argument(
        "-o", "--output",
        default="upns.txt",
        help="Output file for UPNs (one per line). Default: upns.txt"
    )
    mail2upns_parser.add_argument(
        "--env",
        default=".env",
        help="Path to .env file for configuration. Default: .env"
    )
    
    # group2upns command
    group2upns_parser = subparsers.add_parser(
        "group2upns",
        help="Query AD group members and output their UPNs",
        description="Get userPrincipalNames of all members in an Active Directory group"
    )
    group2upns_parser.add_argument(
        "group_name",
        help="Name of the AD group (cn, name, or sAMAccountName)"
    )
    group2upns_parser.add_argument(
        "-o", "--output",
        default="upns.txt",
        help="Output file for UPNs (one per line). Default: upns.txt"
    )
    group2upns_parser.add_argument(
        "--env",
        default=".env",
        help="Path to .env file for configuration. Default: .env"
    )
    
    # names2upns command
    names2upns_parser = subparsers.add_parser(
        "names2upns",
        help="Query AD for UPN using display names",
        description="Convert display names to userPrincipalNames by querying Active Directory across all configured domains"
    )
    names2upns_parser.add_argument(
        "-i", "--input",
        default="names.txt",
        help="Input file with names (one per line). Default: names.txt"
    )
    names2upns_parser.add_argument(
        "-o", "--output",
        default="upns.txt",
        help="Output file for UPNs (one per line). Default: upns.txt"
    )
    names2upns_parser.add_argument(
        "--env",
        default=".env",
        help="Path to .env file for configuration. Default: .env"
    )

    # checkaccount command
    checkaccount_parser = subparsers.add_parser(
        "checkaccount",
        help="Query AD account details by samAccountName, UPN, or email",
        description="Display core account information for a user in Active Directory"
    )
    checkaccount_parser.add_argument(
        "identifier",
        help="sAMAccountName, userPrincipalName, or email address"
    )
    
    # Parse arguments - show help if no command provided
    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(0)
    
    args = parser.parse_args()
    
    # Execute command
    if args.command == "mail2upns":
        from commands import mail2upns
        mail2upns.run(
            input_file=args.input,
            output_file=args.output,
            env_file=args.env
        )
    elif args.command == "group2upns":
        from commands import group2upns
        group2upns.run(
            group_name=args.group_name,
            output_file=args.output,
            env_file=args.env
        )
    elif args.command == "names2upns":
        from commands import names2upns
        names2upns.run(
            input_file=args.input,
            output_file=args.output,
            env_file=args.env
        )
    elif args.command == "checkaccount":
        from commands import checkaccount
        checkaccount.run(
            identifier=args.identifier
        )


if __name__ == "__main__":
    main()

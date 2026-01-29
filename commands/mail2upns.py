# -*- coding: utf-8 -*-
"""
mail2upns command: Query Active Directory for userPrincipalName (UPN) using email addresses.
Uses ADSI via COM, authenticating with the current Windows logon session.
No admin rights and no AD PowerShell required.
"""

import os
import sys
import re

try:
    import win32com.client  # provided by pywin32
except ImportError:
    sys.exit("pywin32 is required. Install it with: pip install pywin32")

# Import shared utilities from parent module
try:
    from pyadadmin import load_env, parse_domain_mappings, get_base_dn
except ImportError:
    # Fallback if run directly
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


def ad_query_by_mail(mail, base_dn=None):
    """
    Query AD for a user where 'mail' equals the given email.
    Returns a dict with UPN, DN, and status.
    Uses LDAP (not GC) to ensure all attributes are available.
    """
    conn = win32com.client.Dispatch("ADODB.Connection")
    conn.Provider = "ADsDSOObject"
    # Empty Open uses current user security context (SSPI)
    conn.Open("Active Directory Provider")

    cmd = win32com.client.Dispatch("ADODB.Command")
    cmd.ActiveConnection = conn

    # Build ADSI search path using LDAP (queries actual domain controllers)
    if not base_dn:
        rootdse = win32com.client.GetObject("LDAP://RootDSE")
        base_dn = rootdse.Get("defaultNamingContext")
    search_base = f"LDAP://{base_dn}"

    # LDAP filter: Search both primary mail and proxyAddresses (secondary emails)
    # This allows finding users by any of their email addresses
    ldap_filter = f"(&(objectClass=user)(|(mail={mail})(proxyAddresses=SMTP:{mail})(proxyAddresses=smtp:{mail})))"

    # Attributes we want back
    attrs = "userPrincipalName,distinguishedName,mail"

    # Subtree search
    cmd.CommandText = f"<{search_base}>;{ldap_filter};{attrs};subtree"

    # Optional: paging to handle large results
    cmd.Properties["Page Size"] = 1000
    cmd.Properties["Timeout"] = 30
    cmd.Properties["Cache Results"] = False
    cmd.Properties["Chase referrals"] = 96  # ADS_CHASE_REFERRALS_ALWAYS (0x60)

    try:
        rs, _ = cmd.Execute()
    except Exception as e:
        return {"email": mail, "upn": "", "dn": "", "status": f"ERROR_EXECUTE: {e}"}

    results = []
    while not rs.EOF:
        record = {}
        # Read fields safely (COM recordset returns None if missing)
        try:
            record["upn"] = rs.Fields("userPrincipalName").Value or ""
        except Exception:
            record["upn"] = ""
        try:
            record["dn"] = rs.Fields("distinguishedName").Value or ""
        except Exception:
            record["dn"] = ""
        try:
            record["mail"] = rs.Fields("mail").Value or ""
        except Exception:
            record["mail"] = ""
        results.append(record)
        rs.MoveNext()

    if not results:
        return {"email": mail, "upn": "", "dn": "", "status": "NOT_FOUND"}

    if len(results) > 1:
        # Multiple matches — return the first but flag ambiguity
        first = results[0]
        return {
            "email": mail,
            "upn": first.get("upn", ""),
            "dn": first.get("dn", ""),
            "status": f"MULTIPLE_MATCHES:{len(results)}"
        }

    first = results[0]
    return {
        "email": mail,
        "upn": first.get("upn", ""),
        "dn": first.get("dn", ""),
        "status": "OK"
    }


def run(input_file="emails.txt", output_file="upns.txt", env_file=".env"):
    """
    Main function for mail2upns command
    
    Args:
        input_file: Path to input file with email addresses (one per line)
        output_file: Path to output file for UPNs (one per line)
        env_file: Path to .env file for configuration
    """
    # Load environment variables
    load_env(env_file)
    
    # Override with command line arguments if provided
    input_file = input_file or os.getenv("INPUT_FILE", "emails.txt")
    output_file = output_file or os.getenv("OUTPUT_FILE", "upns.txt")
    
    # Parse domain mappings
    domain_mapping = parse_domain_mappings()
    
    if not os.path.isfile(input_file):
        print(f"❌ Input file '{input_file}' not found. Create it with one email per line.")
        sys.exit(1)

    # Read emails - extract email addresses from each line using regex
    # Handles formats like:
    #   user@domain.com
    #   Doe John user@domain.com
    #   John Doe <user@domain.com>
    email_pattern = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
    emails = []
    
    with open(input_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                # Extract email address from line
                match = email_pattern.search(line)
                if match:
                    emails.append(match.group(0))

    if not emails:
        print(f"❌ No email addresses found in '{input_file}'")
        sys.exit(1)

    # Discover base DN once
    base_dn = get_base_dn()

    print(f"🔍 Processing {len(emails)} email address(es)...\n")
    
    upns = []
    failures = []
    
    for mail in emails:
        # Check if we have a domain mapping for this email
        email_domain = mail.split("@")[-1] if "@" in mail else ""
        target_dn = domain_mapping.get(email_domain.lower())
        
        if target_dn:
            # Use specific domain DN
            res = ad_query_by_mail(mail, base_dn=target_dn)
        else:
            # Use default domain LDAP search
            res = ad_query_by_mail(mail, base_dn=base_dn)
        
        if res["status"] == "OK" and res["upn"]:
            upns.append(res["upn"])
            print(f"  ✓ {mail} → {res['upn']}")
        else:
            failures.append(f"{res['email']}: {res['status']}")
            print(f"  ✗ {mail} → {res['status']}")

    # Write UPNs to text file (one per line)
    with open(output_file, "w", encoding="utf-8") as out:
        for upn in upns:
            out.write(upn + "\n")

    print(f"\n✓ Successfully resolved {len(upns)} UPN(s) and written to {output_file}")
    
    # Report any failures
    if failures:
        print(f"\n⚠ {len(failures)} failure(s):")
        for failure in failures:
            print(f"  - {failure}")

# -*- coding: utf-8 -*-
"""
names2upns command: Query Active Directory for userPrincipalName (UPN) using display names.
Uses ADSI via COM, authenticating with the current Windows logon session.
No admin rights and no AD PowerShell required.
"""

import os
import sys

try:
    import win32com.client  # provided by pywin32
except ImportError:
    sys.exit("pywin32 is required. Install it with: pip install pywin32")

# Import shared utilities from parent module
try:
    from pyadadmin import load_env, parse_domain_mappings, get_base_dn, ad_query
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

    def ad_query(ldap_filter, attributes, base_dn=None, page_size=1000, timeout=30):
        """Generic AD query function - fallback implementation"""
        conn = win32com.client.Dispatch("ADODB.Connection")
        conn.Provider = "ADsDSOObject"
        conn.Open("Active Directory Provider")
        cmd = win32com.client.Dispatch("ADODB.Command")
        cmd.ActiveConnection = conn
        
        if not base_dn:
            base_dn = get_base_dn()
            if not base_dn:
                return []
        
        search_base = f"LDAP://{base_dn}"
        cmd.CommandText = f"<{search_base}>;{ldap_filter};{attributes};subtree"
        cmd.Properties["Page Size"] = page_size
        cmd.Properties["Timeout"] = timeout
        cmd.Properties["Cache Results"] = False
        cmd.Properties["Chase referrals"] = 96
        
        try:
            rs, _ = cmd.Execute()
        except Exception:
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


def ad_query_by_name(name, base_dn=None):
    """
    Query AD for a user where displayName or cn matches the given name.
    Returns a dict with UPN, DN, and status.
    Uses the generic ad_query function for consistency.
    
    Tries multiple search strategies:
    1. Exact match on displayName, cn, name, sAMAccountName
    2. Reversed name order (if space detected: "John Doe" -> "Doe John")
    3. Wildcard search on displayName and cn
    """
    
    # Strategy 1: Exact match
    ldap_filter = f"(&(objectClass=user)(|(displayName={name})(cn={name})(name={name})(sAMAccountName={name})))"
    results = ad_query(
        ldap_filter=ldap_filter,
        attributes="userPrincipalName,distinguishedName,displayName,cn,name",
        base_dn=base_dn
    )
    
    # Strategy 2: Try reversed name if not found and name contains space
    if not results and " " in name:
        parts = name.split(None, 1)  # Split on first whitespace
        if len(parts) == 2:
            reversed_name = f"{parts[1]} {parts[0]}"
            ldap_filter = f"(&(objectClass=user)(|(displayName={reversed_name})(cn={reversed_name})(name={reversed_name})))"
            results = ad_query(
                ldap_filter=ldap_filter,
                attributes="userPrincipalName,distinguishedName,displayName,cn,name",
                base_dn=base_dn
            )
    
    # Strategy 3: Try wildcard search if still not found
    if not results:
        # Escape special LDAP characters in name parts for wildcard search
        name_escaped = name.replace("\\", "\\5c").replace("*", "\\2a").replace("(", "\\28").replace(")", "\\29").replace("\0", "\\00")
        ldap_filter = f"(&(objectClass=user)(|(displayName=*{name_escaped}*)(cn=*{name_escaped}*)))"
        results = ad_query(
            ldap_filter=ldap_filter,
            attributes="userPrincipalName,distinguishedName,displayName,cn,name",
            base_dn=base_dn
        )

    if not results:
        return {"name": name, "upn": "", "dn": "", "status": "NOT_FOUND"}

    if len(results) > 1:
        # Multiple matches — return the first but flag ambiguity
        first = results[0]
        return {
            "name": name,
            "upn": first.get("userPrincipalName", ""),
            "dn": first.get("distinguishedName", ""),
            "displayName": first.get("displayName", ""),
            "status": f"MULTIPLE_MATCHES:{len(results)}"
        }

    first = results[0]
    return {
        "name": name,
        "upn": first.get("userPrincipalName", ""),
        "dn": first.get("distinguishedName", ""),
        "displayName": first.get("displayName", ""),
        "status": "OK"
    }


def run(input_file="names.txt", output_file="upns.txt", env_file=".env"):
    """
    Main function for names2upns command
    
    Args:
        input_file: Path to input file with names (one per line)
        output_file: Path to output file for UPNs (one per line)
        env_file: Path to .env file for configuration
    """
    # Load environment variables
    load_env(env_file)
    
    # Override with command line arguments if provided
    input_file = input_file or os.getenv("INPUT_FILE", "names.txt")
    output_file = output_file or os.getenv("OUTPUT_FILE", "upns.txt")
    
    # Parse domain mappings
    domain_mapping = parse_domain_mappings()
    
    if not os.path.isfile(input_file):
        print(f"❌ Input file '{input_file}' not found. Create it with one name per line.")
        sys.exit(1)

    # Read names
    with open(input_file, "r", encoding="utf-8") as f:
        names = [line.strip() for line in f if line.strip()]

    if not names:
        print(f"❌ No names found in '{input_file}'")
        sys.exit(1)

    # Discover base DN once (default domain)
    base_dn = get_base_dn()
    
    # Get all domains to search (default + any mapped domains)
    domains_to_search = [base_dn]
    if domain_mapping:
        for domain_dn in domain_mapping.values():
            if domain_dn not in domains_to_search:
                domains_to_search.append(domain_dn)

    print(f"🔍 Processing {len(names)} name(s) across {len(domains_to_search)} domain(s)...\n")
    
    upns = []
    failures = []
    
    for name in names:
        found = False
        res = None
        
        # Try searching in all configured domains
        for domain_dn in domains_to_search:
            res = ad_query_by_name(name, base_dn=domain_dn)
            
            if res["status"] == "OK" and res["upn"]:
                upns.append(res["upn"])
                display_info = f" ({res.get('displayName', '')})" if res.get('displayName') else ""
                print(f"  ✓ {name} → {res['upn']}{display_info}")
                found = True
                break
            elif res["status"].startswith("MULTIPLE_MATCHES"):
                # Found multiple matches in this domain
                upns.append(res["upn"])
                print(f"  ⚠ {name} → {res['upn']} (Warning: {res['status']})")
                found = True
                break
        
        if not found:
            # Not found in any domain
            if res:
                failures.append(f"{name}: {res['status']}")
                print(f"  ✗ {name} → {res['status']}")
            else:
                failures.append(f"{name}: NOT_FOUND")
                print(f"  ✗ {name} → NOT_FOUND")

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


if __name__ == "__main__":
    # Allow running this module directly for testing
    import argparse
    parser = argparse.ArgumentParser(description="Convert names to UPNs by querying AD")
    parser.add_argument("-i", "--input", default="names.txt", help="Input file with names")
    parser.add_argument("-o", "--output", default="upns.txt", help="Output file for UPNs")
    parser.add_argument("--env", default=".env", help="Path to .env file")
    args = parser.parse_args()
    
    run(input_file=args.input, output_file=args.output, env_file=args.env)

# -*- coding: utf-8 -*-
"""
group2upns command: Query Active Directory group members and output their UPNs.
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
    from pyadadmin import load_env, get_base_dn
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

    def get_base_dn():
        """Get the default naming context (base DN) from RootDSE"""
        try:
            rootdse = win32com.client.GetObject("LDAP://RootDSE")
            return rootdse.Get("defaultNamingContext")
        except Exception as e:
            print(f"⚠ Failed to read RootDSE: {e}")
            return None


def ad_query_group_members(group_name, base_dn=None, external_domain_netbios=None):
    """
    Query AD for group members and return their UPNs.
    Returns a list of dicts with UPN, DN, and status for each member.
    
    Args:
        group_name: Name of the group to search for
        base_dn: Base DN to search in (uses default domain if not specified)
        external_domain_netbios: NetBIOS name of external domain for resolving foreign security principals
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

    # LDAP filter: Search for the group by name or CN
    ldap_filter = f"(&(objectClass=group)(|(cn={group_name})(name={group_name})(sAMAccountName={group_name})))"

    # Attributes we want back from the group
    attrs = "distinguishedName,member"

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
        return {"error": f"ERROR_EXECUTE: {e}", "members": []}

    if rs.EOF:
        return {"error": "GROUP_NOT_FOUND", "members": []}

    # Get the group's distinguished name and members
    try:
        group_dn = rs.Fields("distinguishedName").Value or ""
    except Exception:
        group_dn = ""

    # Get member DNs from the group
    member_dns = []
    try:
        members_field = rs.Fields("member").Value
        if members_field:
            # Could be a single value or an array
            if isinstance(members_field, (list, tuple)):
                member_dns = list(members_field)
            else:
                member_dns = [members_field]
    except Exception:
        pass

    if not member_dns:
        return {"error": None, "group_dn": group_dn, "members": []}

    # Now query each member to get their UPN
    members = []
    for member_dn in member_dns:
        member_info = ad_query_user_by_dn(member_dn)
        
        # If it's a foreign security principal, try to resolve it
        if member_info and member_info.get("is_foreign"):
            foreign_info = resolve_foreign_principal(member_dn, external_domain_netbios)
            # Merge the info, preferring the resolved foreign principal data
            if foreign_info.get("upn"):
                member_info = foreign_info
            elif foreign_info.get("status"):
                # Update status with more specific info
                member_info.update(foreign_info)
        
        if member_info:
            members.append(member_info)

    return {"error": None, "group_dn": group_dn, "members": members}


def ad_query_user_by_dn(dn):
    """
    Query AD for a specific user by their DN and return their UPN.
    Uses direct LDAP bind to automatically connect to the correct domain.
    
    This method works across domains in the forest because:
    - LDAP://CN=User,DC=domain,DC=com automatically routes to the correct DC
    - Works for users in different domains than the group
    - No need to specify domain - the DN contains all routing information
    
    Returns a dict with UPN, DN, and display name.
    """
    # Use direct LDAP bind to get user attributes
    # This automatically connects to the correct domain controller based on the DN
    try:
        user_obj = win32com.client.GetObject(f"LDAP://{dn}")
        
        # Get UPN
        try:
            upn = user_obj.Get("userPrincipalName") or ""
        except Exception:
            upn = ""
        
        # Get display name
        try:
            display_name = user_obj.Get("displayName") or ""
        except Exception:
            display_name = ""
        
        # Get sAMAccountName
        try:
            sam_account_name = user_obj.Get("sAMAccountName") or ""
        except Exception:
            sam_account_name = ""
        
        # Get mail
        try:
            mail = user_obj.Get("mail") or ""
        except Exception:
            mail = ""
        
        # Check if this is a foreign security principal
        is_foreign = False
        try:
            obj_class = user_obj.Get("objectClass")
            if obj_class:
                if isinstance(obj_class, (list, tuple)):
                    is_foreign = any("foreignsecurityprincipal" in str(c).lower() for c in obj_class)
                else:
                    is_foreign = "foreignsecurityprincipal" in str(obj_class).lower()
        except Exception:
            pass
        
        return {
            "dn": dn,
            "upn": upn,
            "display_name": display_name,
            "sam_account_name": sam_account_name,
            "is_foreign": is_foreign,
            "status": "OK" if upn else "NO_UPN"
        }
        
    except Exception as e:
        return {
            "dn": dn,
            "upn": "",
            "display_name": "",
            "sam_account_name": "",
            "is_foreign": False,
            "status": f"ERROR: {e}"
        }


def resolve_foreign_principal(dn, external_domain_netbios=None):
    """
    Resolve a foreign security principal by querying the external domain using NetBIOS name.
    Foreign security principals are references to users/groups from external domains.
    
    Args:
        dn: Distinguished name of the foreign security principal
        external_domain_netbios: NetBIOS name of external domain (from .env configuration)
    
    Returns dict with UPN and other details if accessible.
    """
    try:
        # Extract SID from the foreign security principal DN
        # Format: CN=S-1-5-21-...,CN=ForeignSecurityPrincipals,DC=...
        if 'CN=S-' not in dn:
            return {
                "dn": dn,
                "upn": "",
                "display_name": "",
                "is_foreign": True,
                "is_user": False,
                "status": "NO_SID_IN_DN"
            }
        
        sid_string = dn.split(',')[0].replace('CN=', '')
        
        # Try using NetBIOS domain name if provided
        if external_domain_netbios:
            try:
                # Try LDAP binding with NetBIOS name and SID
                # Format: LDAP://NETBIOSNAME/<SID=...>
                external_user = win32com.client.GetObject(f"LDAP://{external_domain_netbios}/<SID={sid_string}>")
                
                # Get UPN from the external user
                try:
                    upn = external_user.Get("userPrincipalName") or ""
                except Exception:
                    upn = ""
                
                try:
                    display_name = external_user.Get("displayName") or ""
                except Exception:
                    display_name = ""
                
                try:
                    sam_account = external_user.Get("sAMAccountName") or ""
                except Exception:
                    sam_account = ""
                
                return {
                    "dn": dn,
                    "upn": upn,
                    "display_name": display_name,
                    "sam_account_name": sam_account,
                    "is_foreign": True,
                    "is_user": True,
                    "sid": sid_string,
                    "status": "OK" if upn else "RESOLVED_NO_UPN"
                }
            except Exception as bind_error:
                # NetBIOS binding failed - provide helpful status
                error_msg = str(bind_error)
                error_code = ""
                
                # Extract error code if present
                if "(" in error_msg and ")" in error_msg:
                    try:
                        error_code = error_msg.split("(")[1].split(",")[0]
                    except:
                        pass
                
                # Provide helpful status based on error code
                if "-2147016656" in error_msg or "8007208D" in error_msg:
                    status = "NO_TRUST: Domain trust not configured"
                elif "800708AC" in error_msg or "800704DC" in error_msg:
                    status = "NO_TRUST: Domain unreachable"
                elif "80070005" in error_msg or "-2147024891" in error_msg:
                    status = "ACCESS_DENIED: Insufficient permissions"
                else:
                    status = f"UNRESOLVED: {error_code if error_code else 'Check trust'}"
                
                return {
                    "dn": dn,
                    "upn": "",
                    "display_name": "",
                    "is_foreign": True,
                    "is_user": False,
                    "sid": sid_string,
                    "status": status
                }
        else:
            # No NetBIOS name configured
            return {
                "dn": dn,
                "upn": "",
                "display_name": "",
                "is_foreign": True,
                "is_user": False,
                "sid": sid_string,
                "status": "NO_NETBIOS: External domain NetBIOS name not configured"
            }
            
    except Exception as e:
        return {
            "dn": dn,
            "upn": "",
            "display_name": "",
            "is_foreign": True,
            "is_user": False,
            "status": f"ERROR: {str(e)[:50]}"
        }


def run(group_name=None, output_file="upns.txt", env_file=".env", recursive=False):
    """
    Main function for group2upns command
    
    Args:
        group_name: Name of the AD group to query
        output_file: Path to output file for UPNs (one per line)
        env_file: Path to .env file for configuration
        recursive: Whether to recursively query nested groups (not implemented yet)
    """
    # Load environment variables
    load_env(env_file)
    
    # Override with command line arguments if provided
    output_file = output_file or os.getenv("OUTPUT_FILE", "upns.txt")
    
    # Get external domain configuration from environment
    external_domain_netbios = os.getenv("EXTERNAL_DOMAIN_NETBIOS", "")
    
    if not group_name:
        print("❌ Group name is required. Use: uv run python pyadmin.py group2upns <group_name>")
        sys.exit(1)

    print(f"🔍 Querying AD group: {group_name}")
    if external_domain_netbios:
        print(f"   External domain NetBIOS: {external_domain_netbios}")
        print(f"   ℹ Note: Requires domain trust to resolve external users")
    else:
        print(f"   ⚠ No external domain configured - foreign security principals will not be resolved")
    print()
    
    # Query the group using LDAP
    result = ad_query_group_members(
        group_name,
        external_domain_netbios=external_domain_netbios
    )
    
    if result.get("error"):
        print(f"❌ Error: {result['error']}")
        sys.exit(1)
    
    members = result.get("members", [])
    
    if not members:
        print(f"⚠ Group '{group_name}' found but has no members")
        print(f"  Group DN: {result.get('group_dn', 'N/A')}")
        # Create empty output file
        with open(output_file, "w", encoding="utf-8") as out:
            pass
        print(f"\n✓ Empty output file created: {output_file}")
        sys.exit(0)
    
    print(f"📋 Found {len(members)} member(s) in group\n")
    
    upns = []
    non_users = []
    foreign_principals = []
    foreign_resolved = []
    foreign_unresolved = []
    no_upn = []
    
    for member in members:
        # Extract display info
        display_info = member.get('display_name') or member.get('sam_account_name') or 'Unknown'
        
        # Check if it's a foreign security principal (external domain user/group)
        if member.get("is_foreign"):
            # Check if we successfully resolved it
            if member.get("upn"):
                # Successfully resolved external user with UPN
                upns.append(member["upn"])
                foreign_resolved.append(member)
                sid_info = f" [SID: {member.get('sid', 'N/A')[:30]}...]" if member.get('sid') else ""
                print(f"  ✓ {display_info} → {member['upn']} (external){sid_info}")
            else:
                # Could not resolve or no UPN
                foreign_unresolved.append(member)
                dn = member.get('dn', '')
                if 'CN=S-' in dn:
                    sid = dn.split(',')[0].replace('CN=', '')
                    display_info = f"External ({sid[:25]}...)"
                status = member.get('status', 'UNRESOLVED')
                print(f"  ⊙ {display_info} - {status}")
        elif member.get("upn"):
            # Has UPN - add it
            upns.append(member["upn"])
            print(f"  ✓ {display_info} → {member['upn']}")
        else:
            # No UPN - might be group, contact, or disabled user
            no_upn.append(member)
            print(f"  ⊙ {display_info} - NO_UPN")
    
    # Write UPNs to text file (one per line)
    with open(output_file, "w", encoding="utf-8") as out:
        for upn in upns:
            out.write(upn + "\n")
    
    print(f"\n✓ Successfully resolved {len(upns)} UPN(s) and written to {output_file}")
    
    # Report statistics
    if foreign_resolved:
        print(f"  ✓ {len(foreign_resolved)} external user(s) resolved")
    if foreign_unresolved:
        print(f"  ⊙ {len(foreign_unresolved)} external user(s) could not be resolved (domain trust required)")
    if no_upn:
        print(f"  ⊙ {len(no_upn)} member(s) without UPN (groups, contacts, etc.)")
    
    # Additional info about external users
    if foreign_unresolved:
        print(f"\n  ℹ  External users require:")
        print(f"     • Domain trust between your domain and the external domain")
        print(f"     • Network connectivity to the external domain")
        print(f"     • Read permissions for the external domain users")

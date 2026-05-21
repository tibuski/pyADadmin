# -*- coding: utf-8 -*-
"""
checkaccount command: Query Active Directory for user account details.
Supports lookup by sAMAccountName, userPrincipalName, or email address.
Uses ADSI via COM, authenticating with the current Windows logon session.
"""

import os
import sys
from datetime import datetime, timezone

try:
    import win32com.client  # provided by pywin32
except ImportError:
    sys.exit("pywin32 is required. Install it with: pip install pywin32")

try:
    from pyadadmin import load_env, parse_domain_mappings, get_base_dn, ad_query
except ImportError:
    def load_env(env_file=".env"):
        if os.path.exists(env_file):
            with open(env_file, "r", encoding="utf-8") as file_handle:
                for line in file_handle:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        key, value = line.split("=", 1)
                        os.environ[key.strip()] = value.strip()

    def parse_domain_mappings(mappings_str=""):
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
        try:
            rootdse = win32com.client.GetObject("LDAP://RootDSE")
            return rootdse.Get("defaultNamingContext")
        except Exception as error:
            print(f"⚠ Failed to read RootDSE: {error}")
            return None

    def ad_query(ldap_filter, attributes, base_dn=None, page_size=1000, timeout=30):
        connection = win32com.client.Dispatch("ADODB.Connection")
        connection.Provider = "ADsDSOObject"
        connection.Open("Active Directory Provider")

        command = win32com.client.Dispatch("ADODB.Command")
        command.ActiveConnection = connection

        if not base_dn:
            base_dn = get_base_dn()
            if not base_dn:
                return []

        search_base = f"LDAP://{base_dn}"
        command.CommandText = f"<{search_base}>;{ldap_filter};{attributes};subtree"
        command.Properties["Page Size"] = page_size
        command.Properties["Timeout"] = timeout
        command.Properties["Cache Results"] = False
        command.Properties["Chase referrals"] = 96

        try:
            recordset, _ = command.Execute()
        except Exception:
            return []

        results = []
        attribute_list = [attribute.strip() for attribute in attributes.split(",")]

        while not recordset.EOF:
            record = {}
            for attribute in attribute_list:
                try:
                    value = recordset.Fields(attribute).Value
                    record[attribute] = value if value is not None else ""
                except Exception:
                    record[attribute] = ""
            results.append(record)
            recordset.MoveNext()

        return results


UF_ACCOUNTDISABLE = 0x0002
UF_DONT_EXPIRE_PASSWD = 0x10000
FILETIME_NEVER = 9223372036854775807
ANSI_RED = "\033[31m"
ANSI_GREEN = "\033[32m"
ANSI_RESET = "\033[0m"


def escape_ldap_value(value):
    """Escape LDAP filter special characters."""
    return (
        value.replace("\\", r"\5c")
        .replace("*", r"\2a")
        .replace("(", r"\28")
        .replace(")", r"\29")
        .replace("\x00", r"\00")
    )


def build_domains_to_search():
    """Return the default domain plus configured mapped domains."""
    default_base_dn = get_base_dn()
    domains_to_search = []

    if default_base_dn:
        domains_to_search.append(default_base_dn)

    for domain_dn in parse_domain_mappings().values():
        if domain_dn and domain_dn not in domains_to_search:
            domains_to_search.append(domain_dn)

    return domains_to_search


def normalize_proxy_addresses(proxy_addresses):
    """Extract email values from proxyAddresses."""
    if not proxy_addresses:
        return []

    if isinstance(proxy_addresses, str):
        values = [proxy_addresses]
    else:
        values = list(proxy_addresses)

    emails = []
    for value in values:
        if not value:
            continue
        if ":" in value:
            prefix, address = value.split(":", 1)
            if prefix.lower() == "smtp" and address:
                emails.append(address)
        else:
            emails.append(value)

    return emails


def build_full_name(result):
    """Build a full name from AD attributes."""
    full_name = " ".join(
        part for part in [result.get("givenName", ""), result.get("sn", "")] if part
    ).strip()
    if full_name:
        return full_name
    return result.get("cn", "") or result.get("displayName", "")


def filetime_to_datetime(filetime_value):
    """Convert Windows FILETIME to UTC datetime."""
    if not filetime_value:
        return None

    if hasattr(filetime_value, "HighPart") and hasattr(filetime_value, "LowPart"):
        try:
            high_part = int(filetime_value.HighPart)
            low_part = int(filetime_value.LowPart) & 0xFFFFFFFF
            filetime_integer = (high_part << 32) | low_part
        except Exception:
            return None
    else:
        try:
            filetime_integer = int(filetime_value)
        except Exception:
            try:
                filetime_integer = int(str(filetime_value))
            except Exception:
                return None

    if filetime_integer <= 0 or filetime_integer == FILETIME_NEVER:
        return None

    unix_timestamp = (filetime_integer - 116444736000000000) / 10000000
    return datetime.fromtimestamp(unix_timestamp, tz=timezone.utc)


def get_account_status(user_account_control):
    """Return enabled/disabled status from userAccountControl."""
    try:
        control_value = int(user_account_control)
    except (TypeError, ValueError):
        return "UNKNOWN", None

    if control_value & UF_ACCOUNTDISABLE:
        return "Disabled", ANSI_RED
    return "Active", ANSI_GREEN


def get_password_status(result):
    """Return password expiration status from computed password expiry."""
    try:
        control_value = int(result.get("userAccountControl", 0) or 0)
    except (TypeError, ValueError):
        control_value = 0

    if control_value & UF_DONT_EXPIRE_PASSWD:
        return "Not expired (never expires)", ANSI_GREEN

    expiry_time = filetime_to_datetime(result.get("msDS-UserPasswordExpiryTimeComputed"))
    if expiry_time is None:
        return "Unknown", None

    if expiry_time <= datetime.now(timezone.utc):
        return "Expired", ANSI_RED
    return f"Not expired (expires {expiry_time.astimezone().strftime('%Y-%m-%d %H:%M')})", ANSI_GREEN


def colorize(text, color_code):
    """Wrap text with ANSI color codes when a color is provided."""
    if not color_code:
        return text
    return f"{color_code}{text}{ANSI_RESET}"


def format_label(text):
    """Render labels with a fixed width."""
    return f"{text:<12}"


def find_user(identifier, domains_to_search):
    """Find a user by sAMAccountName, UPN, or email across configured domains."""
    escaped_identifier = escape_ldap_value(identifier.strip())
    if not escaped_identifier:
        return None, "EMPTY_INPUT"

    if "@" in identifier:
        ldap_filter = (
            "(&(objectCategory=person)(objectClass=user)"
            f"(|(userPrincipalName={escaped_identifier})"
            f"(mail={escaped_identifier})"
            f"(proxyAddresses=SMTP:{escaped_identifier})"
            f"(proxyAddresses=smtp:{escaped_identifier})))"
        )
    else:
        ldap_filter = (
            "(&(objectCategory=person)(objectClass=user)"
            f"(sAMAccountName={escaped_identifier}))"
        )

    attributes = (
        "displayName,givenName,sn,cn,userPrincipalName,mail,proxyAddresses,"
        "userAccountControl,msDS-UserPasswordExpiryTimeComputed,distinguishedName"
    )

    all_results = []
    for base_dn in domains_to_search:
        results = ad_query(ldap_filter=ldap_filter, attributes=attributes, base_dn=base_dn)
        for result in results:
            if result not in all_results:
                all_results.append(result)

    if not all_results:
        return None, "NOT_FOUND"

    if len(all_results) > 1:
        return all_results[0], f"MULTIPLE_MATCHES:{len(all_results)}"

    return all_results[0], "OK"


def print_account_info(identifier, result, status):
    """Print account information in a readable format."""
    display_name = result.get("displayName", "") or result.get("cn", "") or ""
    full_name = build_full_name(result)
    primary_mail = result.get("mail", "")
    all_emails = []

    if primary_mail:
        all_emails.append(primary_mail)

    for address in normalize_proxy_addresses(result.get("proxyAddresses")):
        if address and address.lower() not in {item.lower() for item in all_emails}:
            all_emails.append(address)

    account_status, account_color = get_account_status(result.get("userAccountControl"))
    password_status, password_color = get_password_status(result)
    email_display = "-"
    if all_emails:
        email_display = f"{all_emails[0]} (primary)"

    print(f"{format_label('Input')} : {identifier}")
    if status.startswith("MULTIPLE_MATCHES"):
        print(f"{format_label('Warning')} : {status}")
    print(f"{format_label('Display name')} : {display_name or '-'}")
    print(f"{format_label('Full name')} : {full_name or '-'}")
    print(f"{format_label('UPN')} : {result.get('userPrincipalName', '') or '-'}")
    print(f"{format_label('Emails')} : {email_display}")
    for address in all_emails[1:]:
        print(f"{'':15}{address}")
    print(f"{format_label('Account')} : {colorize(account_status, account_color)}")
    print(f"{format_label('Password')} : {colorize(password_status, password_color)}")
    print(f"{format_label('DN')} : {result.get('distinguishedName', '') or '-'}")
    print()


def run(identifier):
    """Main function for checkaccount command."""
    load_env(".env")

    identifier = (identifier or "").strip()
    if not identifier:
        print("❌ Identifier is required. Use a sAMAccountName, UPN, or email address.")
        sys.exit(1)

    domains_to_search = build_domains_to_search()
    if not domains_to_search:
        print("❌ Could not determine any Active Directory search base.")
        sys.exit(1)

    print()
    print(f"🔍 Searching {len(domains_to_search)} domain(s) for '{identifier}'...")
    print()
    result, status = find_user(identifier, domains_to_search)

    if not result:
        print(f"✗ {identifier} → {status}")
        sys.exit(1)

    print_account_info(identifier, result, status)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Check an AD account by sAMAccountName, UPN, or email")
    parser.add_argument("identifier", help="sAMAccountName, userPrincipalName, or email address")
    arguments = parser.parse_args()

    run(identifier=arguments.identifier)
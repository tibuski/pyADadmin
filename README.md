# pyADadmin

Active Directory administration utilities using ADSI/COM via pywin32. Queries run with current user credentials, no elevated privileges required.

## Commands

- `mail2upns` - Convert email addresses to UPNs
- `group2upns` - Extract UPNs from AD group membership
- `names2upns` - Convert display names to UPNs (searches all configured domains)
- `checkaccount` - Show account details for a user by `sAMAccountName`, UPN, or email

## Setup

```powershell
uv sync
cp .env.example .env  # Optional: configure domain mappings
```

## Usage

### mail2upns

Query AD by email address (searches `mail` and `proxyAddresses` attributes).

```powershell
# Basic usage
echo "user@domain.com" > emails.txt
uv run python pyadadmin.py mail2upns

# Custom files
uv run python pyadadmin.py mail2upns -i input.txt -o output.txt
```

Automatically extracts email addresses from lines containing names and emails:
```
user@domain.com
Doe John user@domain.com
John Doe <user@domain.com>
```

LDAP filter: `(|(mail=X)(proxyAddresses=SMTP:X)(proxyAddresses=smtp:X))`

Optional `.env` configuration:
```properties
DOMAIN_MAPPINGS=example.com=DC=example,DC=com;another.com=DC=another,DC=com
```

### group2upns

Extract UPNs from AD group members. Filters out non-user objects (groups, contacts).

```powershell
uv run python pyadadmin.py group2upns "GroupName"
uv run python pyadadmin.py group2upns "GroupName" -o output.txt
```

Searches by `cn`, `name`, or `sAMAccountName`. Resolves cross-domain members (within forest) and foreign security principals (trusted domains).

Optional `.env` for external domain resolution:
```properties
EXTERNAL_DOMAIN_NETBIOS=EXTDOMAIN
```

### names2upns

Query AD by display name. Searches all configured domains (default + DOMAIN_MAPPINGS).

```powershell
echo "John Doe" > names.txt
uv run python pyadadmin.py names2upns
uv run python pyadadmin.py names2upns -i input.txt -o output.txt
```

Search strategies (in order):
1. Exact match: `displayName`, `cn`, `name`, `sAMAccountName`
2. Reversed name: "John Doe" → "Doe John" (if space detected)
3. Wildcard match: `*John Doe*` on `displayName` and `cn`

Stops at first match across domains. Reports multiple matches if found.

### checkaccount

Query one user by `sAMAccountName`, `userPrincipalName`, or email address.

```powershell
uv run python pyadadmin.py checkaccount jdoe
uv run python pyadadmin.py checkaccount john.doe@contoso.com
```

Search behavior:
1. If input contains `@`, search `userPrincipalName`, `mail`, and `proxyAddresses`
2. Otherwise search exact `sAMAccountName`
3. Search default domain plus all domains from `DOMAIN_MAPPINGS`

Output fields:
- `Display name`
- `Full name`
- `UPN`
- `Emails` (`mail` + SMTP values from `proxyAddresses`)
- `Account` (`Active`, `Disabled`, or `UNKNOWN`)
- `Password` (`Not expired`, `Expired`, `Not expired (never expires)`, or `Unknown`)
- `DN`

## Implementation

- ADSI/COM queries via pywin32
- Uses current user credentials (SSPI)
- LDAP queries with referral chasing enabled
- Page size: 1000 results
- Timeout: 30 seconds

### Shared utilities (pyadadmin.py)

- `load_env()` - Parse .env files
- `parse_domain_mappings()` - Parse domain DN mappings
- `get_base_dn()` - Query RootDSE for default naming context
- `ad_query()` - Generic LDAP query function

### Command structure

```
commands/
├── mail2upns.py    - LDAP filter: mail/proxyAddresses
├── group2upns.py   - Group lookup + member DN resolution
├── names2upns.py   - LDAP filter: displayName/cn/name/sAMAccountName
└── checkaccount.py - Exact account lookup + status decoding
```

## Requirements

- Windows with AD access
- Python 3.8+
- pywin32

## Adding commands

1. Create `commands/yourcommand.py`
2. Import shared utilities: `from pyadadmin import ad_query, load_env, get_base_dn`
3. Implement `run()` function
4. Add argument parser in `pyadadmin.py`
5. Add command handler in main()

Example:
```python
from pyadadmin import ad_query

def run(input_file, output_file, env_file):
    results = ad_query(
        ldap_filter="(&(objectClass=user)(sAMAccountName=*))",
        attributes="userPrincipalName,sAMAccountName"
    )
    # Process results...
```

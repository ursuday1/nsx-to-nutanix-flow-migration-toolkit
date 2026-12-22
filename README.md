# Nutanix Flow Migration & VM Tagging Toolkit

> *"Why click 208 times in Prism Central when you can write 8 scripts, run `--dry-run` 14 times, and still double-check the firewall rules at 3 AM?"*

Welcome to the **Nutanix Flow Microsegmentation Migration Toolkit** — a collection of Python scripts built to turn an NSX/firewall Excel export into Nutanix Prism Central categories, Address Groups, Service Groups, and Flow v4.2 Network Security Policies *before* your VMs even land in the cluster, and then tag those VMs once they arrive.

---

## Repository Layout

```text
.
├── Migrate Flow Policies/
│   ├── Create Categories.py       # Reads Excel -> creates PC categories + handoff JSON
│   ├── Create Flow Policies.py    # Reads handoff JSON/Excel -> creates Flow v4.2 policies
│   ├── Get Address Groups.py      # Fetches existing PC Address Groups (v4 w/ v3 fallback)
│   ├── Get Service Groups.py      # Fetches existing PC Service Groups (v4 w/ v3 fallback)
│   └── sample_data.xlsx           # Sanitized sample workbook (safe for Git!)
├── Tag VMs/
│   ├── assign_categories_to_vms.py      # Matches & tags VMs by IP, hostname, word, & shorthand
│   ├── tag_unprotected_subnet_vms.py    # Safety-net tagger for unprotected VMs on named subnets
│   └── delete_address_groups.py         # The "oops, let's clean up Address Groups" button
├── .gitignore                     # Keeps real xlsx, generated JSONs, and __pycache__ out of Git
└── README.md
```

---

## Prerequisites

- **Python 3.10+**
- `openpyxl` (only needed for reading `.xlsx` files in `Create Categories.py` and `Create Flow Policies.py`; everything in `Tag VMs/` and the `Get *.py` scripts uses **Python standard library only** — zero pip drama).
- Prism Central credentials (either passed at runtime or via environment variables):

```bash
export NUTANIX_PC_HOST="10.0.0.10"
export NUTANIX_PC_PORT="9440"          # optional, defaults to 9440
export NUTANIX_USERNAME="admin"
export NUTANIX_PASSWORD="your-password"
```

---

## The Migration Playbook (Order of Operations)

### Step 1 — Create Categories from Excel
Reads category keys from Column `C` (`Policy`) and secured targets from Column `H` (`Destinations`), normalizes `&` → `and`, skips subnets/`ANY`/unresolved NSX UUIDs, and writes `created_categories.json`.

```bash
# Preview safely first (no Prism Central calls)
python3 "Migrate Flow Policies/Create Categories.py" \
  --excel "Migrate Flow Policies/sample_data.xlsx" \
  --dry-run

# Create categories in Prism Central
python3 "Migrate Flow Policies/Create Categories.py" \
  --excel "Migrate Flow Policies/sample_data.xlsx"
```

> **Pro tip:** Pass `--run-flow-policies` if you like living dangerously and want Step 1 and Step 2 back-to-back.

---

### Step 2 — Create Flow v4.2 Policies (Before VMs Are Migrated)
Generates inbound-focused `NetworkSecurityPolicy` objects (default state: `MONITOR` — because nobody puts untested firewall policies straight into `ENFORCE` on a Monday).

What it handles automatically:
- Reuses existing Prism Central **Service Groups** on exact port matches, otherwise falls back to custom TCP/UDP port specs.
- Reuses or creates **Address Groups** when a rule has multiple IPv4/CIDR sources or IP ranges.
- Groups identical inbound rule signatures into shared policies where applicable.
- **Smart intra-tier action (`INTRA_GROUP`)**: Automatically sets `ALLOW` when the secured-entity category name represents 2+ VMs (e.g. `app_sql01_sql02`, `mvsql3-mvsql303`, `sql01_101`, `avs_crm_servers`) while keeping single-VM prefixed categories (e.g. `env_rpt01`, `avs_mvsql8`) at `DENY`.

```bash
# Dry-run review using the sample workbook and generated categories JSON
python3 "Migrate Flow Policies/Create Flow Policies.py" \
  --categories-file "Migrate Flow Policies/created_categories.json" \
  --excel "Migrate Flow Policies/sample_data.xlsx" \
  --dry-run

# Create policies in Prism Central
python3 "Migrate Flow Policies/Create Flow Policies.py" \
  --categories-file "Migrate Flow Policies/created_categories.json" \
  --excel "Migrate Flow Policies/sample_data.xlsx"
```

---

### Step 3 — Migrate Your VMs, Then Tag Them Automatically
Once the VMs actually exist in Prism Central, scan all categories and VMs in PC and attach every matching category to its VM:

- **IP matching** against learned, configured, and secondary NIC IPs.
- **Exact & FQDN/short-hostname matching** (`vm01.corp.local` ↔ `vm01`, case-insensitive).
- **Composite word matching** (`avs_mvsql10_mvsql1010` → matches `mvsql10` and `mvsql1010`, without falsely matching `mvsql1`).
- **Numeric shorthand expansion** (`sql01_101` → also matches `sql101`; `mvad01_02` → also matches `mvad02`).
- **IP + hostname combo**: If a VM matches both an IP category and a hostname category, both are attached.

```bash
# Preview every VM <-> category match and export an audit report
python3 "Tag VMs/assign_categories_to_vms.py" --dry-run --report tag_plan.json

# Apply tags (pass --yes to skip the 'ASSIGN' confirmation prompt)
python3 "Tag VMs/assign_categories_to_vms.py" --yes
```

---

### Step 4 — Safety Net for Unprotected VMs on a Subnet
Got VMs sitting on a subnet with **no categories**, or with categories that aren't protected by **any** Flow Security Policy? This script resolves Nutanix **subnet names** (e.g. `VLAN100-Production`), hydrates every Flow policy's rules (even when the v4 list API omits `rules`), checks all categories attached to each VM, and applies a fallback category to anything unprotected.

Edit `TARGET_SUBNET_NAMES`, `DEFAULT_CATEGORY_KEY`, and `DEFAULT_CATEGORY_VALUE` at the top of `Tag VMs/tag_unprotected_subnet_vms.py`, or pass them via CLI:

```bash
# Preview unprotected VMs on named subnets
python3 "Tag VMs/tag_unprotected_subnet_vms.py" \
  --subnet "VLAN100-Production" \
  --subnet "VLAN124-App" \
  --dry-run

# Automated / non-interactive run (--yes skips the 'TAG' confirmation prompt)
python3 "Tag VMs/tag_unprotected_subnet_vms.py" \
  --pc-host 10.0.0.10 \
  --username admin \
  --password 'your-password' \
  --subnet "VLAN100-Production" \
  --category-key "Default-Security-Policy" \
  --category-value "Unprotected_Subnet_VM" \
  --yes
```

> If a VM is already protected by a Flow policy—or already has the default category—the script leaves it completely alone.

---

### Bonus Utilities (For Debugging & Cleanup)

- **Fetch existing Address Groups / Service Groups** (with automatic v4 → v3 fallback):
  ```bash
  python3 "Migrate Flow Policies/Get Address Groups.py"
  python3 "Migrate Flow Policies/Get Service Groups.py"
  ```
- **Delete all Address Groups** (with `--dry-run`, `--backup`, ETag `If-Match` handling, and Prism async task tracking — fails loudly if a group is still referenced by a Flow policy):
  ```bash
  python3 "Tag VMs/delete_address_groups.py" --dry-run
  python3 "Tag VMs/delete_address_groups.py" --backup address_groups_backup.json
  ```

---

## Git Hygiene

`.gitignore` intentionally excludes:
- Production/working Excel files (`*.xlsx`, `*.xls`, `~$*`) **except** `Migrate Flow Policies/sample_data.xlsx`
- Generated JSON state, backups, and reports (`*.json`)
- Python bytecode and macOS clutter (`__pycache__/`, `*.py[cod]`, `.DS_Store`)

So you can commit safely without accidentally pushing your entire internal IP plan to GitHub.

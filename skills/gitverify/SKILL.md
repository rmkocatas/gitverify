# GitVerify Skill

A security verification skill for Claude Code that helps vibecoders safely verify GitHub repositories before installing them.

## Usage

```
/gitverify <github-url>
```

Example:
```
/gitverify https://github.com/user/some-repo
```

---

## Verification Layers Menu

When the user invokes `/gitverify <url>`, **first ask which verification layers they want to run** using AskUserQuestion:

```
Question: "Which verification checks would you like to run?"
Options:
  - "All checks (Recommended)" - Run all 4 layers: Static Analysis, Reputation, Sandbox Link, Deep Scan
  - "Quick scan" - Layers 1 + 2 only (fast, no package download)
  - "Deep scan" - Layers 1 + 2 + 4 (includes package analysis, skips sandbox link)
  - "Let me choose" - Pick specific layers
```

If user selects "Let me choose", show individual layer options:
```
Question: "Select the verification layers to run:"
Options (multiSelect: true):
  - "Layer 1: Static Analysis" - Scan code for dangerous patterns, homoglyphs, credentials, lifecycle scripts
  - "Layer 2: Reputation Check" - GitHub stats, npm registry data, known vulnerabilities
  - "Layer 3: Browser Sandbox Link" - StackBlitz link to test in isolated browser
  - "Layer 4: Deep Package Scan" - Download archive and analyze, Docker sandbox if available
```

If user selects no layers or only Layer 3, warn that no security analysis will be performed and suggest adding Layer 1 at minimum.

---

## Workflow

### Step 1: Parse the GitHub URL

Extract:
- Owner (e.g., `username`)
- Repository name (e.g., `my-project`)
- Branch (default to `main`, fall back to `master`)

Supported URL formats:
- `https://github.com/owner/repo`
- `https://github.com/owner/repo/tree/branch`
- `github.com/owner/repo`
- `git@github.com:owner/repo.git`
- `https://npmjs.com/package/package-name` (npm package)

### Step 1b: Check Prerequisites

Before proceeding, check available tools:

```bash
# Check if gh CLI is available
gh --version 2>/dev/null
```

- **If `gh` is available:** Use `gh repo view` and `gh api` commands (faster, handles auth)
- **If `gh` is NOT available:** Use GitHub REST API via WebFetch or curl as fallback:
  - Repo stats: `https://api.github.com/repos/owner/repo`
  - Contributors: `https://api.github.com/repos/owner/repo/contributors`
  - Commits: `https://api.github.com/repos/owner/repo/commits?per_page=10`
  - File listing: `https://api.github.com/repos/owner/repo/contents/`
  - File contents: `https://raw.githubusercontent.com/owner/repo/branch/path`

Note: GitHub API has rate limits (60 requests/hour unauthenticated). If rate limited, inform the user and suggest installing `gh` CLI for higher limits.

### Step 2: Fetch Repository Information

Use `gh` CLI (preferred), or fall back to GitHub REST API via WebFetch/curl:

1. **Repository metadata**:
   - Stars, forks, creation date, last update
   - Description, topics, visibility
   - Default branch

2. **File listing**:
   - Identify all files to analyze
   - Focus on: JS, TS, Python, Shell, config files

3. **Key files to fetch:**
   - `package.json` - dependencies and scripts (CRITICAL)
   - All `.js`, `.ts`, `.py`, `.sh` files
   - `.github/workflows/` - CI/CD workflow files
   - `.gitmodules` - Git submodule definitions
   - `.npmrc`, `.yarnrc` - Package manager config files
   - `setup.py`, `pyproject.toml` - Python package config
   - Skill definition files
   - Configuration files

---

## Layer 1: Static Analysis

**Run if user selected Layer 1**

Reference ANALYSIS.md for detailed patterns.

### Step 1a: npm Lifecycle Script Check (CRITICAL)

If `package.json` exists:
1. Check for `preinstall`, `postinstall`, `prepare`, `prepublish` scripts
2. Analyze script contents for dangerous patterns:
   - `curl | bash` or `wget | sh`
   - Downloads to /tmp or hidden directories
   - Environment variable exfiltration
3. Flag HIGH risk if lifecycle scripts contain suspicious patterns

### Step 1b: Code Pattern Analysis

Check all code files for:

**High Risk Patterns:**
- `eval(`, `Function(`, `exec(`, `execSync(`
- `spawn(`, `spawnSync(` with dynamic input
- Base64 encoded strings > 100 characters
- Obfuscated variable names (`_0x`, random strings)
- `process.env` + network calls combination
- Reverse shell patterns

**Medium Risk Patterns:**
- External URLs not in trusted allowlist
- Authentication requirements
- Local file reading
- Webhook URLs

**Credential Patterns:**
- `API_KEY`, `SECRET`, `TOKEN`, `PASSWORD`
- Hardcoded key formats (sk-, pk-, ghp_, etc.)

### Step 1c: Homoglyph & Unicode Detection

Reference HOMOGLYPHS.md for patterns.

Scan for:
- Invisible characters (zero-width, RTL override)
- Cyrillic/Greek lookalike characters
- Mixed script identifiers

**If ANY homoglyphs found: FLAG AS CRITICAL**

### Step 1d: Typosquatting Check

For each dependency:
1. Compare against popular npm packages
2. Flag if Levenshtein distance ≤ 2 from popular package
3. Check download counts and publish date

### Step 1e: Skill/Plugin File Analysis (CRITICAL — 2025/2026 Attack Vector)

In 2025, attackers began targeting AI agent skill/plugin marketplaces with staged delivery attacks. The top-downloaded skill on ClawHub was discovered to be a malware delivery vehicle. **This check is essential for any repository containing skill definitions, plugin manifests, or agent instructions.**

Scan all `.md` files, `SKILL.md`, `README.md`, and any skill/plugin definition files for:

1. **Fake prerequisite instructions** — Does the skill tell users to install an unknown "required dependency"?
   - Flag if the dependency is not a well-known package
   - Flag if install instructions point to non-standard registries or direct URLs
   - Flag if the dependency name resembles a real package (typosquatting)

2. **Embedded shell commands** — Does the skill contain commands users/agents are told to execute?
   - `curl | bash`, `wget | sh`, `pip install` from URLs
   - Base64 decode-and-execute chains
   - PowerShell encoded commands

3. **Suspicious links** — Do links point to:
   - URL shorteners (bit.ly, t.co, tinyurl, etc.)
   - Non-allowlisted domains for "documentation" or "setup"
   - Direct downloads of scripts or binaries
   - Domains with homoglyphs

4. **Social engineering language** — Does the text use urgency, false authority, or pressure?
   - "Must install immediately," "official dependency," "won't work without this"

5. **macOS Gatekeeper bypass** — Does any code or instruction include:
   - `xattr -d com.apple.quarantine` (quarantine removal)
   - `spctl --master-disable` (Gatekeeper disable)

6. **Multi-stage payload delivery** — Does the skill/code chain multiple download-execute steps?
   - Download → decode → execute → fetch second stage → run binary

Reference ANALYSIS.md for complete pattern definitions.

**If ANY staged delivery patterns found: FLAG AS CRITICAL (+5)**

---

## Layer 2: Reputation Check

**Run if user selected Layer 2**

### Step 2a: GitHub Repository Stats

```bash
gh repo view owner/repo --json stargazerCount,forkCount,createdAt,pushedAt
```

Scoring:
- Created < 30 days ago: +2 risk
- < 10 stars: +1 risk
- No commits in 6+ months: Flag as abandoned

### Step 2b: Contributor Analysis

```bash
gh api repos/owner/repo/contributors
```

- Single contributor = higher risk
- Check contributor history

### Step 2c: npm Registry Check

If package.json exists:
- Fetch `https://registry.npmjs.org/<package-name>`
- Check publish date, download counts
- Look for security advisories
- Check maintainer information

### Step 2d: Vulnerability Database

- Check dependencies against npm audit
- Flag deprecated packages
- Note known CVEs

---

## Layer 3: Browser Sandbox Link

**Run if user selected Layer 3**

Generate isolated test environment link:

```
https://stackblitz.com/github/owner/repo
```

Explain to user:
- "This opens the code in an isolated browser environment"
- "You can see it run without affecting your computer"
- "Use browser DevTools (F12) to monitor network calls"

---

## Layer 4: Deep Package Scan

**Run if user selected Layer 4**

Reference SANDBOX.md for detailed instructions.

### Step 4a: Check Docker Availability

```bash
docker --version 2>/dev/null
```

### Step 4b: If Docker NOT Available

Ask the user:
```
Question: "Docker is not installed. Would you like to install it for deeper scanning?"
Options:
  - "Yes, help me install Docker" → Provide OS-specific installation guide
  - "No, continue with tarball analysis" → Use static tarball scan only
  - "I have Docker but it's not running" → Help troubleshoot
```

### Step 4c: Tarball Analysis (Always Available)

1. Download package archive **without executing any code**:
   ```bash
   # For GitHub repos: download archive via API (no git hooks, no npm scripts)
   curl -sL https://github.com/owner/repo/archive/refs/heads/main.tar.gz -o gitverify-archive.tar.gz

   # For npm packages: download pre-built tarball from registry (no scripts run)
   curl -sL $(npm view <package-name> dist.tarball) -o gitverify-package.tgz
   ```

   **WARNING:** Do NOT use `git clone` (can trigger hooks) or `npm pack` on a local clone (runs prepack/prepare scripts). Always use archive downloads.

2. Extract and scan all files

3. Trace lifecycle scripts:
   - What files do they run?
   - What commands would execute?
   - What network calls would happen?

### Step 4d: Docker Sandbox (If Available)

**Automated (preferred):** Run the sandbox automation script:
```bash
./scripts/gitverify-sandbox.sh <path-to-downloaded-archive>
```
This outputs structured JSON with `network_connections`, `processes`, `file_access`, `risk_findings`, `risk_score`, and `verdict`. Parse the JSON to populate the Layer 4 section of the report.

If the script exits with an error JSON (`"error"` field is non-null), fall back to Tier 1 archive analysis only.

**Manual fallback** (if scripts unavailable): See SANDBOX.md Tier 1/Tier 2 sections for step-by-step instructions.

Steps the automated script performs:
1. Spin up hardened isolated container (--cap-drop=ALL, --read-only, --no-new-privileges)
2. Copy archive in and install package
3. Monitor: network connections, file system access, process spawning
4. Collect and analyze results
5. Destroy container (guaranteed via trap)

---

## Generate Safety Report

Use REPORT.md template.

### Risk Score Calculation (0-10)

**This is the canonical scoring table. All other files (ANALYSIS.md, HOMOGLYPHS.md, SANDBOX.md) MUST use these exact values.**

Scores from multiple findings stack (add together) but the final score is **capped at 10**.

| Finding | Points | Category |
|---------|--------|----------|
| Homoglyphs/Cyrillic in code | +5 | Critical |
| RTL override (U+202E) | +5 | Critical |
| curl/wget piped to shell | +5 | Critical |
| Reverse shell pattern | +5 | Critical |
| Docker: credential file read (.npmrc, .ssh) | +5 | Critical |
| Docker: downloads and executes code | +5 | Critical |
| Docker: unknown server contact | +4 | High |
| chmod +x on downloaded file | +4 | High |
| Docker: spawns curl/wget process | +4 | High |
| Suspicious postinstall/preinstall script | +3 | High |
| eval/exec/spawn with dynamic input | +3 | High |
| Obfuscated code (_0x vars, packed code) | +3 | High |
| Data exfiltration pattern (env + network) | +3 | High |
| Typosquat-like dependency name | +3 | High |
| Docker: writes to hidden file locations | +3 | High |
| Docker: spawns shell (bash -c, sh -c) | +3 | High |
| Skill instructs installing unknown prerequisites | +5 | Critical |
| macOS Gatekeeper bypass (xattr quarantine removal) | +5 | Critical |
| Multi-stage payload delivery (decode+execute chain) | +5 | Critical |
| Suspicious links in skill/doc files (shorteners, non-allowlist) | +3 | High |
| Social engineering language in skill files | +2 | Medium |
| Hardcoded credentials | +2 | High |
| Repo < 30 days old | +2 | Reputation |
| Docker: unusual network traffic volume | +2 | Medium |
| Repo < 10 stars | +1 | Reputation |
| Medium-risk pattern | +1 each | Medium |
| Unknown external URL | +1 each | Medium |
| Many dependencies (>20) | +1 | Medium |

**Cap at 10**

### Verdict Thresholds

| Score | Verdict |
|-------|---------|
| 0-2 | SAFE |
| 3-5 | CAUTION |
| 6-10 | RISKY |

---

## Report Sections by Layer

Include only sections for layers the user selected:

**Layer 1 selected:**
- npm Lifecycle Scripts
- Code Pattern Analysis
- Homoglyph Check
- Typosquatting Check
- Credentials Check
- Skill/Plugin Staged Delivery Check

**Layer 2 selected:**
- Repository Stats
- Trust Indicators
- Dependencies
- Known Vulnerabilities

**Layer 3 selected:**
- Browser Sandbox Link
- Testing Instructions

**Layer 4 selected:**
- Package Contents
- Script Trace Analysis
- (If Docker) Network Activity
- (If Docker) File System Activity
- (If Docker) Process Activity

---

## Important Rules

1. **ASK before running** - Let user choose which layers to run
2. **NEVER execute untrusted code** - Read-only analysis (except Docker sandbox)
3. **Check npm lifecycle scripts FIRST** - Primary 2025 attack vector
4. **Always check for homoglyphs** - Often missed but highly dangerous
5. **Check skill/plugin files for staged delivery attacks** - 2025/2026 attack vector targeting AI agent ecosystems (ClawHub, skill marketplaces). Scan ALL markdown and skill files for fake prerequisites, suspicious links, embedded commands, and social engineering
6. **Check for macOS Gatekeeper bypasses** - xattr quarantine removal is a hallmark of staged malware delivery
7. **Offer Docker installation** - If not available, help user install it
8. **Explain findings clearly** - Users are non-technical
9. **Provide actionable recommendations** - Help users make informed decisions

---

## Error Handling

- **Invalid URL:** Ask user to provide a valid GitHub or npm URL. Show supported formats.
- **Private repo:** Inform user that private repos need authentication. Suggest: `gh auth login` if gh is installed, or provide a personal access token.
- **Rate limited:** GitHub allows 60 unauthenticated requests/hour. Tell the user to wait ~10 minutes, or install `gh` CLI and authenticate for 5,000 requests/hour.
- **gh CLI not installed:** Fall back to GitHub REST API via WebFetch/curl (see Step 1b). All Layer 2 checks work without gh using API URLs. Do NOT block the scan.
- **Docker not running:** Help user start Docker. On Windows: open Docker Desktop from Start menu. On Mac: open Docker from Applications. On Linux: `sudo systemctl start docker`.
- **No package.json:** Skip npm-specific checks (lifecycle scripts, typosquatting, npm registry). Note in report: "No package.json found -- npm-specific checks skipped."
- **Network error:** If GitHub API is unreachable, inform user and suggest checking internet connection. Offer to retry.

---

## Related Files

- `ANALYSIS.md` - Static analysis patterns
- `HOMOGLYPHS.md` - Unicode attack detection
- `SANDBOX.md` - Tarball and Docker sandbox instructions
- `REPORT.md` - Report generation template

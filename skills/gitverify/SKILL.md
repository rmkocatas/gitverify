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

When the user invokes `/gitverify <url>`, **first ask which verification layers they want to run**:

```
Which security checks would you like to run?

[ ] Layer 1: Static Analysis - Scan code for dangerous patterns
    - Checks for eval(), exec(), obfuscated code
    - Detects homoglyphs and Unicode attacks
    - Finds hardcoded credentials
    - Analyzes npm lifecycle scripts

[ ] Layer 2: Reputation Check - Check trust signals
    - GitHub stats (stars, age, contributors)
    - npm registry data
    - Known vulnerabilities (CVEs)

[ ] Layer 3: Browser Sandbox - Get isolated test link
    - StackBlitz link to run in browser
    - Safe way to see code behavior

[ ] Layer 4: Deep Package Scan - Download and analyze package
    - Downloads tarball without executing
    - Traces what install scripts would do
    - If Docker available: runs in isolated container

Options:
  1. Run ALL checks (Recommended)
  2. Quick scan (Layers 1 + 2 only)
  3. Deep scan (Layers 1 + 2 + 4)
  4. Let me pick specific layers
```

Use AskUserQuestion to let them choose:

```
Question: "Which verification checks would you like to run?"
Options:
  - "All checks (Recommended)" - Run all 4 layers
  - "Quick scan" - Layers 1 + 2 (fast, no package download)
  - "Deep scan" - Layers 1 + 2 + 4 (includes package analysis)
  - "Let me choose" - Pick specific layers
```

If user selects "Let me choose", show individual layer options:
```
Question: "Select the verification layers to run:"
Options (multiSelect: true):
  - "Layer 1: Static Analysis"
  - "Layer 2: Reputation Check"
  - "Layer 3: Browser Sandbox Link"
  - "Layer 4: Deep Package Scan"
```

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

### Step 2: Fetch Repository Information

Use `gh` CLI, curl, or WebFetch to gather:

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

1. Download package without executing:
   ```bash
   npm pack <package> --pack-destination /tmp/gitverify
   ```

2. Extract and scan all files

3. Trace lifecycle scripts:
   - What files do they run?
   - What commands would execute?
   - What network calls would happen?

### Step 4d: Docker Sandbox (If Available)

1. Spin up isolated container
2. Copy and install package
3. Monitor:
   - Network connections
   - File system access
   - Process spawning
4. Collect and analyze results
5. Destroy container

---

## Generate Safety Report

Use REPORT.md template.

### Risk Score Calculation (0-10)

| Finding | Points |
|---------|--------|
| Homoglyphs/RTL override | +5 |
| curl/wget piped to shell | +5 |
| High-risk code pattern | +3 each |
| Suspicious postinstall script | +3 |
| Repo < 30 days old | +2 |
| Hardcoded credentials | +2 |
| Repo < 10 stars | +1 |
| Medium-risk pattern | +1 each |
| Unknown external URL | +1 each |
| Docker: unknown server contact | +4 |
| Docker: credential file read | +5 |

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
5. **Offer Docker installation** - If not available, help user install it
6. **Explain findings clearly** - Users are non-technical
7. **Provide actionable recommendations** - Help users make informed decisions

---

## Error Handling

- **Invalid URL:** Ask user to provide valid GitHub/npm URL
- **Private repo:** Inform user private repos need authentication
- **Rate limited:** Suggest trying again later
- **Docker not running:** Help user start Docker
- **No package.json:** Skip npm-specific checks, note in report

---

## Related Files

- `ANALYSIS.md` - Static analysis patterns
- `HOMOGLYPHS.md` - Unicode attack detection
- `SANDBOX.md` - Tarball and Docker sandbox instructions
- `REPORT.md` - Report generation template

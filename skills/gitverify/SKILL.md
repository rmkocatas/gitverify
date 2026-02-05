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

## Workflow

When the user invokes `/gitverify <url>`, follow this exact workflow:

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

### Step 2: Fetch Repository Information

Use the `gh` CLI tool and WebFetch to gather:

1. **Repository metadata** via `gh repo view owner/repo --json`:
   - Stars, forks, creation date, last update
   - Description, topics, visibility
   - Default branch

2. **File listing** via `gh api repos/owner/repo/git/trees/main?recursive=1`:
   - Identify all files to analyze
   - Focus on: JS, TS, Python, Shell, config files, and skill definitions

3. **Key files to fetch and analyze:**
   - `package.json` - dependencies and scripts (CRITICAL)
   - `requirements.txt` or `pyproject.toml` - Python dependencies
   - All `.md` files in `skills/` directory - skill definitions
   - All `.js`, `.ts`, `.py`, `.sh` files - executable code
   - `.claude/` directory contents - Claude Code configurations
   - Any `install`, `setup`, or `init` scripts

### Step 3: Run Layer 1 - Static Analysis

Reference the ANALYSIS.md file for detailed patterns.

#### Step 3a: npm Lifecycle Script Check (CRITICAL - DO THIS FIRST)

If `package.json` exists:
1. Check for `preinstall`, `postinstall`, `prepare`, `prepublish` scripts
2. If found, analyze script contents for:
   - `curl | bash` or `wget | sh` patterns
   - Downloads to /tmp or hidden directories
   - Environment variable exfiltration
3. Flag with HIGH risk if lifecycle scripts contain suspicious patterns

#### Step 3b: Code Pattern Analysis

For each code file fetched, check for:

**High Risk Patterns (Immediate Red Flags):**
- `eval(`, `Function(`, `exec(`, `execSync(`
- `spawn(`, `spawnSync(` with dynamic input
- Base64 encoded strings longer than 100 characters
- Obfuscated variable names (`_0x`, random strings)
- `process.env` access combined with network calls
- File reads (`fs.read*`) combined with HTTP requests
- Reverse shell patterns (`/bin/sh`, `nc -e`, `bash -i`)

**Medium Risk Patterns (Warnings):**
- External URLs not in trusted allowlist
- Authentication requirements (`login`, `auth`, `token`)
- Local file reading (source code extraction)
- Webhook URLs
- Crypto operations (non-hashing)

**Credential Patterns:**
- `API_KEY`, `SECRET`, `TOKEN`, `PASSWORD`
- Hardcoded strings matching key formats (sk-, pk-, ghp_, etc.)
- Private key headers (`-----BEGIN.*PRIVATE KEY-----`)

#### Step 3c: Homoglyph & Unicode Detection (CRITICAL)

Reference HOMOGLYPHS.md for complete patterns.

Scan ALL text content for:

1. **Invisible characters:**
   - Zero-width space (U+200B)
   - Zero-width joiner (U+200D)
   - Right-to-left override (U+202E) - **CRITICAL: Can reverse code display**
   - Byte order mark (U+FEFF)

2. **Cyrillic/Greek lookalikes:**
   - Characters that look like Latin but are from other scripts
   - Examples: Cyrillic 'а' (U+0430) vs Latin 'a'
   - Check URLs especially for homoglyph domain spoofing

3. **Mixed script detection:**
   - Flag any identifier mixing Latin with Cyrillic/Greek
   - Almost always intentionally malicious

If ANY invisible characters or homoglyphs are found: **FLAG AS CRITICAL RISK**

#### Step 3d: Typosquatting Check

For each dependency in package.json:

1. Compare against list of popular npm packages
2. Calculate similarity (Levenshtein distance)
3. Flag if:
   - Distance ≤ 2 from a popular package
   - Package has low downloads
   - Package was recently published

Examples to catch:
- `lodahs` vs `lodash`
- `expresss` vs `express`
- `axois` vs `axios`

### Step 4: Run Layer 2 - Reputation Checks

Use `gh` CLI and WebFetch to query:

1. **GitHub Repository Stats:**
   ```bash
   gh repo view owner/repo --json stargazerCount,forkCount,createdAt,pushedAt
   ```
   - Flag if created < 30 days ago (+2 risk)
   - Flag if < 10 stars (+1 risk)
   - Flag if no commits in 6+ months (abandoned)

2. **Contributor Analysis:**
   ```bash
   gh api repos/owner/repo/contributors
   ```
   - Single contributor = higher risk
   - Check if contributors have other repos

3. **npm Registry** (if package.json exists):
   - Fetch `https://registry.npmjs.org/<package-name>`
   - Check publish date, download counts
   - Check maintainer information
   - Look for security advisories

4. **Known vulnerability databases:**
   - Check dependencies against npm audit data
   - Flag deprecated packages
   - Note any known CVEs

### Step 5: Run Layer 3 - Sandbox Link Generation

If concerning patterns were found but aren't conclusive:

Generate a StackBlitz link for browser-based testing:
```
https://stackblitz.com/github/owner/repo
```

This allows users to:
- See the code run in an isolated browser environment
- Observe network calls in browser DevTools
- Test without touching their local machine

### Step 6: Generate Safety Report

Use the REPORT.md template to generate a comprehensive report.

**Calculate risk score (0-10):**
- Start at 0
- +5 for homoglyphs or RTL override characters
- +5 for curl/wget piped to shell
- +3 for each high-risk pattern found
- +3 for postinstall/preinstall scripts with suspicious content
- +2 for repo less than 30 days old
- +2 for hardcoded credentials found
- +1 for repo less than 10 stars
- +1 for each medium-risk pattern found
- +1 for each external URL to unknown domains
- Cap at 10

**Verdict thresholds:**
- 0-2: SAFE
- 3-5: CAUTION
- 6-10: RISKY

---

## Important Rules

1. **NEVER install or execute any code** - This is READ-ONLY analysis
2. **Fetch files via gh CLI or raw.githubusercontent.com** - Use appropriate methods
3. **Check npm lifecycle scripts FIRST** - Primary 2025 attack vector
4. **Always check for homoglyphs** - Often missed but highly dangerous
5. **Be thorough but fair** - Don't flag legitimate patterns as malicious
6. **Explain findings clearly** - Users are non-technical, use simple language
7. **Always provide actionable recommendations** - Help users make informed decisions

---

## Error Handling

- **Invalid GitHub URL:** Ask user to provide a valid GitHub repository URL
- **Private repo:** Inform user that private repos cannot be analyzed without authentication
- **Files can't be fetched:** Note which files couldn't be analyzed and why
- **Rate limited:** Inform user and suggest trying again later
- **No package.json:** Note that npm-specific checks were skipped

---

## Related Files

- `ANALYSIS.md` - Detailed pattern matching rules
- `HOMOGLYPHS.md` - Unicode attack detection patterns
- `REPORT.md` - Report generation template

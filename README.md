# GitVerify

A Claude Code skill that helps you safely verify GitHub repositories before installing them.

**For vibecoders who want to stay safe without needing to be security experts.**

## Why GitVerify?

In 2025, npm supply chain attacks exploded:
- **3,180+ malicious packages** confirmed in npm alone
- **Shai-Hulud worm** infected 500+ packages through automatic install scripts
- **100,000+ fake repositories** on GitHub mimicking legitimate projects
- **Homoglyph attacks** using lookalike characters to spoof trusted URLs

GitVerify helps you avoid these threats by analyzing repositories BEFORE you install them.

## Installation

Add this skill to your Claude Code:

```bash
# From GitHub
npx skills add rmkocatas/gitverify
```

## Usage

```
/gitverify https://github.com/user/some-repo
```

GitVerify will ask which verification layers you want to run:

```
Which security checks would you like to run?

1. All checks (Recommended) - Run all 4 layers
2. Quick scan - Layers 1 + 2 (fast, no package download)
3. Deep scan - Layers 1 + 2 + 4 (includes package analysis)
4. Let me choose - Pick specific layers
```

## The Four Verification Layers

### Layer 1: Static Analysis
Scans code for dangerous patterns WITHOUT executing anything.

**What it checks:**
- npm lifecycle scripts (postinstall, preinstall) - #1 attack vector
- Dangerous code patterns (eval, exec, spawn)
- Homoglyphs and Unicode attacks (Cyrillic lookalikes, invisible chars)
- Obfuscated code (base64, hex encoding)
- Hardcoded credentials
- Typosquatting (package names similar to popular ones)

### Layer 2: Reputation Check
Checks trust signals from GitHub and npm.

**What it checks:**
- Repository age, stars, forks, contributors
- Package publish history and download counts
- Known vulnerabilities (CVEs)
- Maintainer reputation

### Layer 3: Browser Sandbox Link
Generates a StackBlitz link to test code in your browser.

**What it provides:**
- Isolated browser environment
- See code run without affecting your computer
- Monitor network calls via DevTools

### Layer 4: Deep Package Scan (NEW)
Downloads and deeply analyzes the package.

**Tier 1 - Tarball Analysis (Always Available):**
- Downloads package via GitHub archive API or npm registry tarball (no code executed)
- Traces what install scripts WOULD do
- Scans all extracted files
- Works on any system, no setup required

**Tier 2 - Automated Docker Sandbox (Auto-Enabled if Docker installed):**
- Single command: `./scripts/gitverify-sandbox.sh <archive>`
- Hardened container (--cap-drop=ALL, --read-only, --pids-limit=256)
- Monitors actual network connections (tcpdump)
- Tracks file system access (inotifywait)
- Captures spawned processes (ps polling)
- Outputs structured JSON with risk score and verdict
- 100% isolated from your system - zero host filesystem access

## Docker Setup (Optional but Recommended)

For the deepest analysis, GitVerify can run packages in an isolated Docker container.

**If Docker isn't installed, GitVerify will ask:**
```
Would you like to install Docker for deeper scanning?
- Yes, help me install Docker
- No, static analysis is enough
- I already have Docker
```

**Installing Docker:**

**Windows/Mac:**
1. Download from https://docker.com/products/docker-desktop
2. Run the installer
3. Restart if prompted
4. Docker starts automatically

**Linux:**
Follow the official Docker installation guide for your distribution:
https://docs.docker.com/engine/install/

```bash
sudo usermod -aG docker $USER
# Log out and back in
```

After installing Docker, GitVerify automatically uses it for sandbox scanning - no configuration needed.

## Example Output

```
GitVerify Safety Report

Repository: example-org/useful-tool
Verdict: CAUTION
Risk Score: 5/10
Layers Run: 1, 2, 4

Summary:
- Code appears functional but repository is new
- Postinstall script contacts external API
- Docker sandbox detected credential file access

Layer 1: Static Analysis [warning]
- postinstall: node setup.js
- External URL: api.example.com
- File system access in src/init.js

Layer 2: Reputation Check [warning]
- Created: 45 days ago
- Stars: 23
- Contributors: 1

Layer 4: Deep Package Scan [warning]
- Method: Docker Container
- Network: Contacted api.example.com (unexpected)
- Files: Read ~/.npmrc (credential file!)

Recommendations:
1. Review why it needs your npm credentials
2. Check api.example.com privacy policy
3. Test in a throwaway project first
```

## Detection Capabilities

| Threat | Layer | Detection Method |
|--------|-------|------------------|
| Malicious postinstall | 1, 4 | Script analysis + Docker monitoring |
| Homoglyph URLs | 1 | Unicode character scanning |
| Typosquatting | 1 | Levenshtein distance from popular packages |
| Obfuscated code | 1 | Base64/hex/minification detection |
| Credential theft | 1, 4 | Pattern matching + file access monitoring |
| Network exfiltration | 4 | Docker network capture |
| Hidden file writes | 4 | Docker filesystem monitoring |
| Reverse shells | 1, 4 | Pattern matching + process monitoring |
| New/suspicious repos | 2 | GitHub age/stars/contributor analysis |
| Known CVEs | 2 | npm audit database |

## What It Cannot Catch

GitVerify significantly reduces risk but isn't perfect:

- **Encrypted payloads** that only decrypt in specific environments
- **Time-delayed malware** that activates later
- **Server-side attacks** where the malicious code runs elsewhere
- **Zero-day techniques** not yet in pattern database
- **Sophisticated evasion** designed to fool analysis tools

Use your judgment for anything marked CAUTION or RISKY.

## 2025 Threat Landscape

GitVerify is designed to catch the most common attacks seen in 2025:

### npm Lifecycle Script Attacks
Malware runs automatically when you `npm install`. The Shai-Hulud worm used this to spread across 500+ packages.

### Homoglyph/Unicode Attacks
Attackers use Cyrillic characters that look identical to Latin letters to create fake URLs like `gіthub.com` (that's a Cyrillic 'і').

### Typosquatting
Fake packages with names like `lodahs` (instead of `lodash`) hoping you'll mistype.

### Repository Confusion
Fake GitHub repos that mimic legitimate projects with copied READMEs but malicious code.

## Privacy

GitVerify only fetches publicly available information. It does not:
- Send your data anywhere
- Store or log repos you analyze
- Execute code on your system (except isolated Docker sandbox)
- Require any accounts or API keys

## Files

```
gitverify/
├── skills/gitverify/
│   ├── SKILL.md        # Main workflow with layer selection
│   ├── ANALYSIS.md     # Static analysis patterns
│   ├── HOMOGLYPHS.md   # Unicode attack detection
│   ├── SANDBOX.md      # Tarball + Docker sandbox
│   └── REPORT.md       # Report generation
├── scripts/
│   ├── gitverify-sandbox.sh          # Automated Docker sandbox orchestrator
│   ├── sandbox-internal-monitor.sh   # In-container monitor (fs, net, proc)
│   └── sandbox-analyze-results.sh    # Result analysis + JSON output
├── README.md
└── LICENSE
```

## Contributing

Found a new attack pattern? Want to improve detection?

1. Fork this repository
2. Add patterns to the appropriate .md file
3. Submit a pull request

## License

MIT - Use freely, stay safe.

---

## References

- [CISA npm Supply Chain Alert (2025)](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem)
- [OWASP NPM Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/NPM_Security_Cheat_Sheet.html)
- [npm Threats and Mitigations](https://docs.npmjs.com/threats-and-mitigations/)
- [Unicode Security Mechanisms](https://unicode.org/reports/tr39/)
- [Trojan Source Attack](https://trojansource.codes/)

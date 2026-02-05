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

## What It Does

Before you install a GitHub repo, npm package, or Claude Code skill, GitVerify analyzes it for:

- **Malicious install scripts** - The #1 attack vector in 2025
- **Homoglyph/Unicode attacks** - Fake characters that look like real ones
- **Typosquatting** - Packages with names similar to popular ones
- **Obfuscated code** - Hidden or scrambled malicious code
- **Data exfiltration** - Code that steals your files or credentials
- **Suspicious patterns** - eval(), exec(), reverse shells, etc.

You get a simple safety report with a clear verdict: **SAFE**, **CAUTION**, or **RISKY**.

## Installation

Add this skill to your Claude Code installation:

```bash
# From local path
claude mcp add-skill /path/to/gitverify-skill

# Or from GitHub (when published)
# npx skills add your-username/gitverify-skill
```

## Usage

Just type in Claude Code:

```
/gitverify https://github.com/some-user/some-repo
```

That's it. You'll get a full safety report.

## Example Output

```
GitVerify Safety Report

Repository: example-org/useful-tool
Verdict: CAUTION
Risk Score: 5/10

Summary:
- Code appears functional but repository is relatively new
- Reads local files and sends to external API
- No malicious patterns detected, but limited trust signals

Layer 1: Static Analysis
- npm Lifecycle Scripts: postinstall runs setup.js (reviewed - configures local settings)
- Homoglyph Check: No suspicious Unicode characters
- Code Patterns: External URL found (api.example.com)

Layer 2: Reputation Check
- Created: 45 days ago
- Stars: 23
- Contributors: 1

Recommendations:
1. Review the external service's privacy policy
2. Test in a throwaway project first
3. Consider waiting for more community adoption
```

## How It Works

### Layer 1: Static Analysis
Reads all code files and checks for dangerous patterns without running anything.

**What it checks:**
- npm lifecycle scripts (preinstall, postinstall) - Primary 2025 attack vector
- Homoglyphs and invisible Unicode characters
- Code execution patterns (eval, exec, spawn)
- Obfuscation (base64, hex encoding, minified malware)
- Data exfiltration (file reads + network requests)
- Hardcoded credentials

### Layer 2: Reputation Check
Checks GitHub stats and npm registry for trust signals.

**What it checks:**
- Repository age, stars, forks, contributors
- Package publish history and download counts
- Known vulnerabilities (CVEs)
- Maintainer history

### Layer 3: Sandbox Links
If something looks suspicious, generates a link to test safely in your browser.

## Detection Capabilities

| Threat | Detection Method |
|--------|-----------------|
| Malicious postinstall | Analyze package.json scripts for dangerous commands |
| Homoglyph URLs | Scan for Cyrillic/Greek lookalike characters |
| Invisible characters | Detect zero-width spaces, RTL overrides |
| Typosquatting | Compare package names to popular packages |
| Obfuscated code | Find base64 blobs, hex strings, _0x variables |
| Credential theft | Pattern match for env var access + network calls |
| Reverse shells | Detect /bin/sh, nc -e, bash -i patterns |
| eval() attacks | Flag dynamic code execution |

## What It Cannot Catch

This tool does **static analysis** - it reads code but doesn't run it. Some things it cannot detect:

- Malicious code that only activates under certain conditions
- Encrypted payloads that decrypt at runtime
- External dependencies that haven't been analyzed
- Server-side attacks (the code phones home to a malicious server)
- Zero-day techniques not yet in our pattern database

GitVerify reduces risk but doesn't eliminate it. Use your judgment for anything marked CAUTION or RISKY.

## 2025 Threat Landscape

GitVerify is designed to catch the most common attacks seen in 2025:

### npm Lifecycle Script Attacks
Malware runs automatically when you `npm install`. The Shai-Hulud worm used this to spread across 500+ packages.

**GitVerify detects:** postinstall scripts, curl|bash patterns, env var exfiltration

### Homoglyph/Unicode Attacks
Attackers use Cyrillic characters that look identical to Latin letters to create fake URLs like `gіthub.com` (that's a Cyrillic 'і').

**GitVerify detects:** Mixed scripts, invisible characters, RTL overrides

### Typosquatting
Fake packages with names like `lodahs` (instead of `lodash`) hoping you'll mistype.

**GitVerify detects:** Package names similar to popular packages

### Repository Confusion
Fake GitHub repos that mimic legitimate projects with copied READMEs but malicious code.

**GitVerify detects:** New repos, low stars, single contributors, suspicious patterns

## Privacy

GitVerify only fetches publicly available information from GitHub. It does not:
- Install anything on your computer
- Send your data anywhere
- Execute any code from the repo being analyzed
- Store or log the repos you analyze

## Contributing

Found a new attack pattern? Want to improve detection? Contributions welcome!

1. Fork this repository
2. Add patterns to `skills/gitverify/ANALYSIS.md`
3. Add tests/examples
4. Submit a pull request

## License

MIT - Use freely, stay safe.

---

## References

- [CISA npm Supply Chain Alert (2025)](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem)
- [OWASP NPM Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/NPM_Security_Cheat_Sheet.html)
- [npm Threats and Mitigations](https://docs.npmjs.com/threats-and-mitigations/)
- [Unicode Security Mechanisms](https://unicode.org/reports/tr39/)
- [Trojan Source Attack](https://trojansource.codes/)

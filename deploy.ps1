# deploy.ps1 -- publish this folder to GitHub Pages (ssidew/ps4testing)
#
#   .\deploy.ps1                 # push main using a PAT in $env:GH_TOKEN
#   .\deploy.ps1 -DryRun         # show what would change, push nothing
#   .\deploy.ps1 -Token ghp_xxx  # explicit token
#
# A fine-grained PAT needs, on repo ssidew/ps4testing:
#   Repository permissions -> Contents: Read and write
#
# Pages is a repo setting, not a script step. Set it once:
#   Settings -> Pages -> Source "Deploy from a branch" -> main / (root)

[CmdletBinding()]
param(
  [string]$Repo    = "ssidew/ps4testing",
  [string]$Branch  = "main",
  [string]$Token   = $env:GH_TOKEN,
  [string]$Message = "",
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$env:GIT_TERMINAL_PROMPT = "0"   # never hang on a credential prompt
$env:GIT_ASKPASS = "echo"

$src = $PSScriptRoot

# What ships. AGENTS.md and port/ stay local. The deploy/serve scripts and
# DEPLOY.md ship too -- they are the repo's own docs, and a wipe that drops
# them makes the next clone a surprise.
$include = @("*.html", "style.css", "README.md", "GUESSES.md", "DEPLOY.md",
             "deploy.ps1", "serve.ps1", "js/*.js", "payload/*")

function Say($m, $cls) {
  $color = switch ($cls) { "ok" { "Green" } "bad" { "Red" } "warn" { "Yellow" } default { "Gray" } }
  Write-Host $m -ForegroundColor $color
}

function Scrub($text) {
  if (-not $Token) { return $text }
  return ($text -replace [regex]::Escape($Token), "***")
}

# Native stderr under EAP=Stop raises NativeCommandError, and git writes
# progress there. Run git quiet, judge by exit code.
function Run-Git([string[]]$CmdArgs) {
  $old = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $out = & git.exe @CmdArgs 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $old
  }
  return @{ out = (($out | Out-String).TrimEnd()); code = $code }
}

if (-not $Message) {
  $Message = "site: race lab instrumentation for the lapse aio/ipv6 race"
}

Say "== ps4 pages deploy ==" "ok"
Say "  source : $src"
Say "  repo   : $Repo ($Branch)"
Say "  mode   : $(if ($DryRun) { 'dry run' } else { 'push' })"

# ---- collect the files that ship --------------------------------------------
$files = @()
foreach ($g in $include) {
  $files += Get-ChildItem -Path (Join-Path $src $g) -File -ErrorAction SilentlyContinue
}
foreach ($dir in @("js", "payload")) {
  $d = Join-Path $src $dir
  if (Test-Path $d) { $files += Get-ChildItem -Path $d -Recurse -File -ErrorAction SilentlyContinue }
}
$files = $files | Sort-Object -Property FullName -Unique

if (-not $files) { Say "nothing matched the deploy list -- wrong folder?" "bad"; exit 1 }
Say "  files  : $($files.Count)"

# ---- token check up front, so a clone is not wasted -------------------------
if (-not $DryRun -and -not $Token) {
  Say ""
  Say "no token. set one and rerun:" "warn"
  Say "  `$env:GH_TOKEN = 'ghp_...'"
  Say "  .\deploy.ps1 -Token ghp_..."
  Say ""
  Say "a fine-grained PAT needs Contents: Read and write on $Repo."
  Say "create one: https://github.com/settings/personal-access-tokens/new"
  Say ""
  Say "dry run still works:  .\deploy.ps1 -DryRun"
  exit 2
}

$remote = if ($Token) { "https://x-access-token:$Token@github.com/$Repo.git" }
          else { "https://github.com/$Repo.git" }

# ---- work in a throwaway clone so the source tree stays untracked -----------
$work = Join-Path ([IO.Path]::GetTempPath()) ("ps4-pages-" + [guid]::NewGuid().ToString("N").Substring(0, 10))
Say "  work   : $work"

try {
  Say ""
  Say "-- clone" "ok"
  $r = Run-Git -CmdArgs @("clone", "--depth", "1", "--branch", $Branch, $remote, $work)
  If ($r.out) { Say (Scrub $r.out) "dim" }
  if ($r.code -ne 0) {
    Say "clone failed -- check repo name, branch, token scope." "bad"
    exit 3
  }

  # ---- replace the working tree with exactly what ships --------------------
  Say "-- sync" "ok"
  Get-ChildItem -Path $work -Force | Where-Object { $_.Name -ne ".git" } | ForEach-Object {
    Remove-Item $_.FullName -Recurse -Force
  }
  foreach ($f in $files) {
    $rel = $f.FullName.Substring($src.Length).TrimStart("\", "/").Replace("\", "/")
    $dst = Join-Path $work $rel
    $parent = Split-Path $dst -Parent
    if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    Copy-Item $f.FullName $dst -Force
    Say ("  + " + $rel)
  }

  # ---- stage, stop early when the tree already matches --------------------
  $null = Run-Git -CmdArgs @("-C", $work, "add", "-A")
  $st = Run-Git -CmdArgs @("-C", $work, "status", "--porcelain")
  if (-not $st.out) {
    Say ""
    Say "live branch already holds this exact tree -- nothing to push." "ok"
    exit 0
  }

  Say ""
  Say "-- diff" "ok"
  $d = Run-Git -CmdArgs @("-C", $work, "diff", "--cached", "--stat")
  Say $d.out

  if ($DryRun) {
    Say ""
    Say "dry run: nothing pushed. drop -DryRun to publish." "warn"
    exit 0
  }

  # ---- commit + push ------------------------------------------------------
  Say ""
  Say "-- commit" "ok"
  $author = if ($env:GIT_AUTHOR_NAME)  { $env:GIT_AUTHOR_NAME }  else { "ps4-jb deploy" }
  $email  = if ($env:GIT_AUTHOR_EMAIL) { $env:GIT_AUTHOR_EMAIL } else { "ps4-jb@users.noreply.github.com" }
  $c = Run-Git -CmdArgs @("-C", $work, "-c", "user.name=$author", "-c", "user.email=$email", "commit", "-m", $Message)
  if ($c.code -ne 0) { Say $c.out "bad"; Say "commit failed" "bad"; exit 4 }

  Say "-- push" "ok"
  $p = Run-Git -CmdArgs @("-C", $work, "push", "origin", "HEAD:refs/heads/$Branch")
  if ($p.code -ne 0) {
    Say (Scrub $p.out) "bad"
    Say "push failed -- a fine-grained PAT needs Contents: Read and write." "bad"
    exit 5
  }
  Say (Scrub $p.out)

  $head = (Run-Git -CmdArgs @("-C", $work, "rev-parse", "--short", "HEAD")).out
  Say ""
  Say "pushed $head to $Repo/$Branch" "ok"
  Say "Pages rebuilds in roughly 30-60s:" "ok"
  Say "  https://ssidew.github.io/ps4testing/"
  Say "  https://ssidew.github.io/ps4testing/kern.html"
  Say ""
  Say "the PS4 browser caches hard. after a push, bust it:" "warn"
  Say "  https://ssidew.github.io/ps4testing/kern.html?v=$head"
}
finally {
  if (Test-Path $work) { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue }
}

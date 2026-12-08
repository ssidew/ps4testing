# Deploying this folder to GitHub Pages

Live site: <https://ssidew.github.io/ps4testing/>
Repo: `ssidew/ps4testing`, branch `main`, served from the repo root.

Everything here is static. There is no build step, no Actions workflow, no
server-side piece. A push to `main` is the deployment.

---

## 0. What ships

`deploy.ps1` publishes exactly this set:

```
*.html  style.css  README.md  GUESSES.md  js/*.js  payload/*
```

`AGENTS.md`, `port/`, `deploy.ps1` and `serve.ps1` stay local. The script clones
the live branch into a throwaway temp directory, wipes the worktree, copies the
list in, commits, and pushes -- your working folder never becomes a git repo and
never gets a `.git`.

---

## 1. One-time: a token

The repo is public, so a clone needs nothing. A push needs credentials.

1. <https://github.com/settings/personal-access-tokens/new>
2. Token name: anything, e.g. `ps4testing-deploy`
3. Expiration: 30 days (or 90, your call)
4. Repository access: **Only select repositories** -> `ssidew/ps4testing`
5. Repository permissions -> **Contents: Read and write**
   (nothing else is required; leave the rest at no access)
6. Generate, copy the `github_pat_...` string

Then either:

```powershell
$env:GH_TOKEN = "github_pat_..."
```

or pass it per run:

```powershell
.\deploy.ps1 -Token "github_pat_..."
```

A classic `ghp_...` token with the `repo` scope also works.

The token is only used inside the script, in the clone URL of a temp directory
that is deleted in the `finally` block. It is never written into this folder and
never printed -- error output is scrubbed through `Scrub()`.

---

## 2. Check before pushing

```powershell
.\deploy.ps1 -DryRun
```

Dry run clones, syncs, stages, and prints the diff stat, then stops. Expected
output for the race-lab change:

```
  + js/race.js
-- diff
 js/race.js    | 600 ++++++++++++++
 kern.html     |  49 +++++-
```

If `js/race.js` is not in the `+` list, the file is missing from this folder and
`kern.html` will fall back to the plain probe.

---

## 3. Push

```powershell
.\deploy.ps1
```

Custom commit message:

```powershell
.\deploy.ps1 -Message "race lab: split verify terms"
```

Exit codes:

| code | meaning |
|---|---|
| 0 | pushed, or the live tree already matched (nothing to do) |
| 2 | no token |
| 3 | clone failed -- repo name, branch, or token scope |
| 4 | commit failed |
| 5 | push rejected -- token needs Contents: Read and write |

---

## 4. Pages setting (once)

The site is already served from `main` / root. If Pages is ever reset:

Settings -> Pages -> **Source: Deploy from a branch** -> Branch `main`,
folder `/ (root)` -> Save.

No `CNAME`, no custom domain, no `.nojekyll` needed: nothing here starts with an
underscore.

---

## 5. Verify the push landed

```powershell
curl.exe -sI https://ssidew.github.io/ps4testing/kern.html
curl.exe -s  https://ssidew.github.io/ps4testing/js/race.js | Select-Object -First 3
```

The first should be `HTTP/1.1 200 OK`. The second should print the file header
(`/* js/race.js -- lapse race lab (14.04)`) within about a minute of the push.
Pages rebuilds in 30-60 seconds; commits show progress under the repo's
**Actions -> pages build and deployment**.

---

## 6. The console caches hard

The PS4 browser will happily serve a cached `kern.html` (and a cached
`js/race.js`) after a deploy. Bust it with a query string on the page URL:

```
https://ssidew.github.io/ps4testing/kern.html?v=<commit>
```

The script prints the commit it just pushed for exactly this. The query string is
ignored by the static server, so nothing breaks.

If the page loads with the new race-lab row visible above the buttons, the new
build is live.

---

## 7. Local serve instead of Pages

```powershell
.\serve.ps1            # port 8080
.\serve.ps1 -Port 8000
```

It prints the LAN URL to open on the console:

```
console: http://192.168.x.x:8080/kern.html
```

Windows Firewall asks once for `python.exe` -- allow it on the private network.
The console still needs internet access: `kern.html` pulls the chain modules from
`https://webkitty.arabpixel.net/src/wobkot/`, only the page itself is local.

---

## 8. Rolling back

```powershell
git clone https://github.com/ssidew/ps4testing.git tmp
cd tmp
git revert --no-edit HEAD
git push
```

Or, in the GitHub UI: repo -> Commits -> the deploy commit -> **Revert**.

Nothing on the console depends on a previous deploy: the page is loaded fresh
each time, and `js/race.js` is additive -- without it `kern.html` logs
"race lab missing" and runs the plain lapse probe unchanged.

---

## Troubleshooting

| symptom | cause | fix |
|---|---|---|
| `git.exe: Authentication failed` | token expired, or wrong scope | regenerate, check Contents: Read and write |
| `remote: Permission to ... denied` | token not scoped to this repo | edit the token's repo access |
| push succeeds, curl still shows the old file | Pages not rebuilt yet, or cached | wait 60s, curl with `?v=<sha>` |
| `fatal: could not read Username` | no token and the prompt is disabled on purpose | pass `-Token` or set `$env:GH_TOKEN` |
| kern.html loads but has no "race lab" row | `js/race.js` did not ship | rerun `-DryRun`, check the `+` list |
| the race lab row says "missing" in the log | `js/race.js` 404'd on the console | same as above; the page still runs the plain probe |

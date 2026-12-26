---
name: break-my-app
description: Checks whether an app leaks data by trying to break into a local copy of it. Creates two test accounts, tries to open one user's data from the other, and looks for leaked keys, open databases, admin actions anyone can use, and missing limits. Use when someone asks whether their app is safe or ready to launch, whether users can see each other's data, or to test, audit or break into their own app.
license: MIT
compatibility: Needs Node.js 20 or newer and an app that can run on this computer.
---

# Break my app

Find out what a stranger could get out of the user's app, prove it, and explain it so someone who can't code understands.

## Rules

- Attack only the copy running on this computer. Never send test requests to a deployed site or a hosted database. `probe.mjs` enforces this; don't work around it.
- Never create, change or delete real data. Check where the app's database lives before any write.
- Something is **proven** only if the probe returned `EXPOSED` or `NO LIMIT SEEN`, or you saw the leaked key in the file yourself. Anything you concluded by reading code is **likely**.
- Never say the app is safe or secure. Say what you checked and what held.
- If you can't or won't run a check, list it under "Not checked" with the reason. Never drop it silently.
- Never print a full key or password.
- Don't change the app until the user has seen the report and asked for fixes.

`SKILL_DIR` below is the folder holding this file.

## 1. Learn the app

Read the routes, the database schema and the login code. Then list:

- every kind of record, and who should be able to see and change it
- every route or query that takes an id, a role, a price or an owner from the request
- every admin action
- every action that costs money or sends messages

If you can't tell whether something is meant to be public, ask the user.

## 2. Scan the files

```bash
node SKILL_DIR/scripts/scan.mjs .
```

Open each line it reports before you repeat it. `FOUND` is a key or environment file in the wrong place. `CHECK` is a setting that may be intended. Supabase `anon` and publishable keys and Firebase web config are meant to be public, so don't report those.

If the project uses Supabase or Firebase, read `references/databases.md`.

## 3. Start a safe copy

The scan lists live services found in environment files. If the app would use a live database, stop and ask the user for a local or test one. Don't edit their environment file yourself. Payments, email and AI calls must also use test mode or stay unused.

If no safe copy is possible, skip step 4, review the code instead, and put every result under "Likely".

Start the app and confirm it answers on a local address.

## 4. Try to break in

Read `references/probe.md`. You don't need to read the scripts. Then write a plan to `.break-my-app/plan.json`:

- two ordinary accounts, `alice` and `bob`, each with their own login
- private records that belong to `alice`
- for each kind of record: `bob` and a logged-out visitor try to read it, and `bob` tries to change and delete it
- `bob` tries every admin action, and tries to make himself an admin
- a limit check on login

```bash
node SKILL_DIR/scripts/probe.mjs .break-my-app/plan.json --json .break-my-app/results.json
```

Fix the plan and run it again if anything is `INCONCLUSIVE`. That means the test failed, not that the app passed. After three tries, list it under "Not checked".

For each `EXPOSED` result, find the line of code responsible.

## 5. Check what the probe can't

Read `references/code-review.md` and go through the parts this app has: payments, webhooks, uploads, AI calls and backups.

## 6. Report

Write `.break-my-app/report.md` and show it to the user. Worst problem first. Use this shape:

```markdown
# What a stranger could do to your app

<One or two sentences: the worst thing that worked, or that nothing you tried got in. Don't sum up what held here.>

## Proven
### <What someone could do, in plain words>
- **What happened:** <who did what, and what they got>
- **Where:** <file:line>
- **Fix:** <the change, in one or two sentences>

## Likely, but not proven
<Same shape, plus what stopped you proving it.>

## Held up
<Each attack the probe reported as `BLOCKED`, one line each. Put anything you only read in the code last and mark it "(read in the code, not tried)".>

## Not checked
<Everything skipped, and why.>
```

Before you show it, compare every sentence with `results.json` and correct any that don't match. "Likely" is only for problems.

Leave out empty sections, except "Not checked". A leaked key must be replaced at the provider, because deleting it from the code doesn't make it private again. Say so.

`.break-my-app/` contains details of open holes. Tell the user to keep it out of git.

## 7. Fix and prove it

When the user asks for fixes, make the smallest change that enforces the rule on the server or in the database. Hiding a button is not a fix. Restart the app and run the same plan again. The attack must now be `BLOCKED`, and the owner must still be able to do it.

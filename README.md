# Break my app

A free skill that gets your AI coding agent to try to break into your app before a stranger does.

An app can look finished and still show one customer's data to another. This skill makes two test accounts on a local copy of your app, tries to open one account's data from the other, and shows you what got through. It works with Claude Code, Codex, OpenCode and other agents that support skills.

## What you get

This is real output from the example app in this repo, shortened:

```text
EXPOSED       Read someone else's note [as bob]
EXPOSED       Change someone else's note [as bob]
EXPOSED       Delete someone else's note [as bob]
EXPOSED       Open the admin user list [as anon]
EXPOSED       Make yourself an admin [as bob]
NO LIMIT SEEN Guess passwords without being slowed down [as anon]
```

Your agent turns the results into a plain report: what someone could do, where the problem is, and how to fix it. Ask it to fix them, and it runs the same attacks again to check that they fail.

## What it checks

**By trying it on your running app**
- Can one user read, change or delete another user's data?
- Can someone who isn't logged in?
- Can a normal user open admin pages or become an admin?
- Can someone keep guessing passwords?

**By reading your files**
- Keys and passwords in your code, your public files or git
- Supabase and Firebase rules that let everyone in
- Payments, webhooks, uploads, and AI calls that could run up a bill

## Install

You need [Node.js](https://nodejs.org) 20 or newer.

```bash
npx skills add begcdn/break-my-app
```

Or copy the `skills/break-my-app` folder into `.claude/skills/` for Claude Code or `.agents/skills/` for Codex. OpenCode reads both.

## Use it

Open your project in your agent and ask:

> Use break-my-app to check whether my app leaks data.

It needs a copy of your app running on your computer with test data. If your app is connected to a live database, the agent should stop and ask you for a test one.

## If your AI refuses

Some AI models refuse security checks or flag the session, even when it's your own app. If that happens, you can run this skill with an uncensored model.

We make [Veil](https://veil.brumeresearch.com), which gives you access to uncensored models. [Set it up in OpenCode](docs/veil.md), or use any other model you like. The skill works the same way.

## What it can't do

It can't tell you your app is safe. It tells you which attacks it tried, which ones worked and what it couldn't check. AI agents make mistakes, so if your app handles payments, health data or anything else that could seriously hurt people, have a security professional review it too.

It only tests apps on your own computer. Use it on apps you own or have permission to test.

## Try it on the example

`examples/leaky-notes` has holes planted in it, including a made-up OpenAI key. `examples/fixed-notes` is the same app with them closed.

```bash
node examples/leaky-notes/server.mjs
```

In a second terminal:

```bash
node skills/break-my-app/scripts/probe.mjs examples/plan.json
```

To run the tests:

```bash
node --test tests/*.test.mjs
```

## License

MIT

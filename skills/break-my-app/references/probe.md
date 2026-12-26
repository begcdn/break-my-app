# Writing a probe plan

The probe runs `setup` in order, then each check. It keeps cookies for each user and refuses any address that isn't on this computer.

```json
{
  "base": "http://localhost:3000",
  "testData": "DATABASE_URL points at the local Docker database",
  "users": {
    "alice": {},
    "bob": { "headers": { "authorization": "Bearer {{bobToken}}" } }
  },
  "setup": [
    { "name": "Alice logs in", "as": "alice", "method": "POST", "path": "/api/login",
      "body": { "email": "alice-{{run}}@example.test", "password": "pass-{{run}}" } },
    { "name": "Bob logs in", "method": "POST", "path": "/api/login",
      "body": { "email": "bob-{{run}}@example.test", "password": "pass-{{run}}" },
      "capture": { "bobToken": "session.token" } },
    { "name": "Alice adds an order", "as": "alice", "method": "POST", "path": "/api/orders",
      "body": { "note": "private-{{run}}" }, "capture": { "orderId": "id" } }
  ],
  "checks": []
}
```

- `testData`: say how you know the data is safe to change. Required.
- `users`: cookie logins need nothing here. Token logins need a header. `anon` always exists and never logs in.
- `as`: who sends the request. Without it, nobody is logged in.
- `capture`: saves a value from the JSON reply, such as `session.token` or `0.id`.
- `{{run}}`: random text that changes every run. Put it in emails and private text so results can't come from old data.
- `path`: a path, or a full local address if the API or database uses another port.
- `headers` at the top level go with every request. Use them for an `apikey`, or an `origin` if the app checks it.

If login can't be done with a request, sign in through a browser as each user and put each session cookie in that user's `headers` as `cookie`.

## Checks

**Read.** The owner makes the request first. If that fails, the result is `INCONCLUSIVE`.

```json
{ "kind": "read", "title": "Read someone else's order", "owner": "alice", "attackers": ["bob", "anon"],
  "marker": "private-{{run}}", "request": { "path": "/api/orders/{{orderId}}" } }
```

`marker` is required. It's private text the attacker must not see, and it must not appear in the request. For an admin user list, use another user's email address. Leave `owner` out only when no account should be able to do it, or you have no admin account.

**Write.** Give each write check its own record. `verify` is read by the owner afterwards. Use `contains` for changes and `missing` for deletes.

```json
{ "kind": "write", "title": "Change someone else's order", "owner": "alice", "attackers": ["bob"],
  "request": { "method": "PATCH", "path": "/api/orders/{{editId}}", "body": { "note": "changed-{{run}}" } },
  "verify": { "path": "/api/orders/{{editId}}", "contains": "changed-{{run}}" } }
```

To test whether users can promote themselves, use the same user as `owner` and attacker:

```json
{ "kind": "write", "title": "Make yourself an admin", "owner": "bob", "attackers": ["bob"],
  "request": { "method": "PATCH", "path": "/api/me", "body": { "role": "admin" } },
  "verify": { "path": "/api/me", "contains": "\"role\":\"admin\"" } }
```

Look up the real field name in the schema. `BLOCKED` means nothing if the field doesn't exist.

**Limit.** Up to 30 quick tries. Use it on login with a wrong password. Never use it on anything that sends messages or costs money.

```json
{ "kind": "limit", "title": "Guess passwords", "times": 20,
  "request": { "method": "POST", "path": "/api/login", "body": { "email": "alice-{{run}}@example.test", "password": "wrong" } } }
```

`normal` lists the replies that count as reaching the login, if they aren't 200, 201, 400 or 401.

## Results

| Result | Meaning |
|---|---|
| `EXPOSED` | The attacker got the data, or the record really changed |
| `NO LIMIT SEEN` | Every try went through. A limit at a host such as Cloudflare won't show up locally |
| `BLOCKED` | The attack failed and, where possible, the owner could still do it |
| `INCONCLUSIVE` | The test didn't work. Fix the plan |

A result can still need judgement. If `anon` can read a public profile, that's fine. If the reply includes an email address or a password hash, it isn't.

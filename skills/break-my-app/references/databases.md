# Databases the browser talks to

With Supabase and Firebase, anyone can skip the interface and query the database directly. The public key in the page is normal. The rules are the only protection.

## Supabase

Test a local stack (`supabase start`), never the hosted project. Its address and keys come from `supabase status`. If the user doesn't have one, review the SQL instead.

Check in the migrations:

- Row Level Security is on for every table in an exposed schema, and each has policies.
- Policies compare the row's owner with `auth.uid()`. `true`, or only checking that someone is logged in, lets every user in.
- `insert` and `update` policies have a `with check`, so nobody can hand rows to someone else.
- Users can't update their own `role`, `plan`, `credits` or similar columns. A policy covers whole rows, not columns.
- Policies don't trust `user_metadata`, which users can edit.
- Views use `security_invoker`, and `security definer` functions check who is calling.
- Private storage buckets have their own policies.

Probe the database directly, not just through the app. Use the local anon key as a top-level header:

```json
{
  "base": "http://127.0.0.1:54321",
  "headers": { "apikey": "LOCAL_ANON_KEY" },
  "users": {
    "alice": { "headers": { "authorization": "Bearer {{aliceToken}}" } },
    "bob": { "headers": { "authorization": "Bearer {{bobToken}}" } }
  }
}
```

- Sign up: `POST /auth/v1/signup` with `email` and `password`. Capture `access_token` and `user.id`.
- Read a table: `GET /rest/v1/orders?select=*`. Bob must not see Alice's marker.
- Create, and get the row back: `POST /rest/v1/orders` with header `"prefer": "return=representation"`. Capture `0.id`.
- Change: `PATCH /rest/v1/orders?id=eq.{{orderId}}`.

A blocked change can still return 204 with nothing changed. That's why write checks re-read the record.

The SQL files may not match the hosted project, because tables made in the dashboard don't appear in them. List that under "Not checked" and suggest the user open Security Advisor in the Supabase dashboard.

## Firebase

Test with the local emulators (`firebase emulators:start`).

- `if true` lets everyone in. `if request.auth != null` lets every user into everyone's data.
- Rules should compare `request.auth.uid` with the owner stored in the document or its path.
- Create and update rules must stop users setting `role`, `ownerId` or similar fields.
- Firestore, Realtime Database and Storage each have their own rules. Check all three.

## Any other database

If only the server talks to it, the protection is in the server code. Every query that takes an id must also filter by the logged-in user.

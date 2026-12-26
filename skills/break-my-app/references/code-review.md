# What to check by reading the code

Put anything you find here under "Likely", unless you proved it. Skip parts the app doesn't have.

**Login and roles**
- Every private route checks the session on the server. Middleware alone can miss API routes and server actions.
- Tokens are verified, not only decoded.
- User ids and roles come from the session, never from the request body.
- Password reset links are random, expire and work once.

**Payments**
- The server looks up the price. It never accepts one from the browser.
- Webhooks verify the provider's signature and handle repeats without paying out twice.
- Access is granted from the webhook or a server lookup, not because someone reached the "thank you" page.

**Actions that cost money**
- AI, email and text message routes need a login or a limit per user.
- The server sets the model and the maximum length.
- Providers have a spending limit. You can't see that from code, so tell the user to check.

**Data that comes back**
- API replies don't include password hashes, tokens or other people's emails.
- Errors don't show stack traces or queries to visitors.

**Input**
- Database queries use parameters, not text joined together.
- User text isn't put on the page as raw HTML.
- Uploads check type and size, and private files aren't at guessable public addresses.
- If the server fetches an address a user typed, it refuses internal ones.

**After something goes wrong**
- Ask whether backups exist and whether anyone has restored one.

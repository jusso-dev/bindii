# Benign traffic fixtures

`sessions.jsonl` holds sanitised benign sessions that the `replay` actor plays back against the dummy upstream. Each line is one session: an ordered list of steps with the method, path, request body (JSON, if any) and the think time before the step, in milliseconds.

The sessions are shaped on ordinary storefront traffic: browsing, a search, a sign-in with a typo, reading items, abandoning a form half filled. They are written by hand for the dummy upstream's routes, not captured from real users.

Rules for adding fixtures:

- No personal data. No real names, email addresses, IP addresses, session tokens, cookies, user agents of real people or identifiers from a production system.
- Paths and bodies must target the dummy upstream's routes (`test/harness/upstream`).
- Keep think times realistic (seconds, not milliseconds) and include the mistakes people make: a mistyped path, a failed sign-in, a rejected form.

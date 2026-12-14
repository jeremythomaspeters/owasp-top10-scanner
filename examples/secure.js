// Secure examples — the fixed version of each snippet in vulnerable.js.
// Run the scanner against this file:  python scanner.py examples/secure.js
// It should report no findings.

// A05 — Parameterized query with placeholders
const user = await db.query("SELECT * FROM users WHERE id = $1", [userId]);

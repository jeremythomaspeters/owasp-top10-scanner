// Vulnerable examples — DO NOT USE IN PRODUCTION
// Each snippet below demonstrates one OWASP Top 10 (2025) weakness.
// Run the scanner against this file:  python scanner.py examples/vulnerable.js
// Every snippet here should produce a finding.

// A05 — SQL built with a template literal
const user = await db.query(`SELECT * FROM users WHERE id = ${userId}`);

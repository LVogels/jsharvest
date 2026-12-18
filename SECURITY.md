# Security policy

## Intended use
jsharvest is for **authorized** testing only (your own systems, or targets covered by a program
policy that permits it). It performs only read-only GET requests for public JavaScript, inside the
scope you give it. Read the program policy first and respect its rate limits and header rules.

## Reporting a vulnerability in jsharvest
jsharvest parses untrusted input (remote JavaScript, HTML, HAR/Burp exports). Please report
issues such as scope bypasses, secret leakage into output, injection into reports, or
denial-of-service via crafted input through GitHub's private vulnerability reporting
("Security" tab -> "Report a vulnerability") rather than a public issue.

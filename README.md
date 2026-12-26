# BUNT: Web Security Headers Scanner

By Mediouni Youssef. Python 3.8+, built with requests, BeautifulSoup and Rich.

## Features
- Security headers, including a real Content-Security-Policy parser
- Cookie flags, CORS, version disclosure, TLS certificate
- Same-site crawling, JSON output

## Install and use
```bash
pip install .
bunt -f example.com          # normal
bunt -f example.com -t 2     # slow: 2s between requests
bunt -f example.com -a       # fast: 10 parallel requests
bunt -f example.com -m 50 --json
```

## Tests
```bash
python -m unittest discover -s tests -v
```

## Limits
The score is a heuristic, not a security audit. Scan only sites you own or have permission to test.
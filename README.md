# SCOUT-RECON
<img width="956" height="617" alt="Screenshot 2026-12-07 122049" src="https://github.com/user-attachments/assets/e8aafdc2-3957-4a51-ace3-f884f9d17b93" />
Wildcard recon harness for bug bounty work. Wraps subfinder and httpx,
tracks changes across the last 3 runs, filters live hosts by HTTP status
code, exports plain .txt lists, and can feed those lists to other tools.

## Requirements

- Python 3.8+ (standard library only)
- subfinder and httpx (ProjectDiscovery) in PATH

## Install

    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

    git clone https://github.com/ffjh567/scout-recon.git
    cd scout-recon
    python3 scout.py

You can also pass the scope directly:

    python3 scout.py "*.target.com"

## Features

- Subdomain discovery (subfinder) with live host probing (httpx)
- Change tracking: new and removed subdomains versus the previous run
- View results by status code (200, 403, 4xx, all)
- Plain .txt exports in recon_wildcard_<domain>/exports/
- Run other tools on the lists. Custom commands use {input} (list file)
  and {domain} placeholders

## Disclaimer

Only use this against assets you are authorized to test, such as targets
in scope of a bug bounty program or VDP.

# EndPoint_Krawler

**Version:** 1.0.0  
**Author:** DATIX  
**Language:** Python 3

## Overview

EndPoint_Krawler is a Python-based URL endpoint crawler and security assessment utility designed for authorized security testing.

It crawls same-host URLs, discovers query-parameter endpoints, identifies target IP addresses, checks common public paths, and supports SQLmap integration for further testing.

## Features

- Same-host URL crawling.
- Discovery of URLs containing query parameters (`=`).
- Target IP address resolution.
- Common public path discovery with color-coded HTTP status codes.
- Separate parameter URL wordlist and crawler reports.
- Individual URL selection for SQLmap testing.
- Customizable SQLmap database selection and testing options.
- SQLmap output logging.

## Requirements

- Python 3
- Required Python packages listed in `requirements.txt`
- SQLmap installed separately for SQLmap integration.

## Installation

Clone the repository:

```bash
git clone https://github.com/cyberdatix/EndPoint_Krawler.git
cd EndPoint_Krawler
```

Install dependencies:

```bash
python3 -m pip install -r requirements.txt
```

## Usage

Run the tool:

```bash
python3 EndPoint_Krawler.py
```

Follow the interactive menu and enter the target information when prompted.

## Output

The tool saves its generated reports and URL wordlists separately. SQLmap logs are stored in:

```text
output/sqlmap_logs/
```

## Disclaimer

EndPoint_Krawler is intended for authorized security testing, educational purposes, and security research.

Only scan websites and systems for which you have explicit permission. The author is not responsible for misuse or unauthorized activity.

## Author

**DATIX**

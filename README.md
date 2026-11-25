# NetGuard Network Vulnerability Scanner

Flask-based network vulnerability scanner that uses Nmap service detection and optionally enriches detected CPEs with CVE and CVSS data from the NVD API.

## Setup

Install the dependencies:

```powershell
python -m pip install -r requirements.txt
```

Set the NVD API key in the environment. Do not put the key in source code:

```powershell
$env:NVD_API_KEY = "your-nvd-api-key"
```

Run the application:

```powershell
python app.py
```

The scanner expects `nmap.exe` in the project layout or available on `PATH`. Create the first user at `/setup`, then start a scan from the dashboard.

Only scan systems that you own or have explicit permission to assess.

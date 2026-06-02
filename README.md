# File Inclusion Vulnerability Scanner

This project matches the course task: a Python procedural scanner that crawls
links and forms, injects file inclusion payloads into parameters, and reports
which links/forms show clear evidence of a file inclusion vulnerability.

## Files

- `lfi_scanner.py`: scanner implementation.
- `local_lfi_lab.py`: local-only test lab for scanner verification.
- `test_record.md`: test steps and expected outputs for the report.

## Run The Local Test Lab

```powershell
cd D:\tmp\file_include_scanner
python .\local_lfi_lab.py --host 127.0.0.1 --port 8090
```

Open or scan:

```powershell
python .\lfi_scanner.py http://127.0.0.1:8090/ --max-depth 1
```

Expected result: the scanner reports the vulnerable `file` GET parameter and
the vulnerable `template` POST parameter. The safe endpoint should not be
reported.

## DVWA Test Command

DVWA has been deployed with Docker Compose on this machine:

- Source directory: `D:\tmp\dvwa\DVWA`
- Compose file: `D:\tmp\dvwa\DVWA\compose.yml`
- Web URL: `http://127.0.0.1:4280/`
- Login: `admin/password`
- Docker services: `dvwa-dvwa-1` and `dvwa-db-1`

The database has been initialized from `setup.php`, and the scanner can log in
and set the security level to `low` automatically.

```powershell
python .\lfi_scanner.py http://127.0.0.1:4280/ --max-depth 1 --dvwa-login --username admin --password password --dvwa-security low
```

You can also scan the file inclusion page directly:

```powershell
python .\lfi_scanner.py "http://127.0.0.1:4280/vulnerabilities/fi/?page=include.php" --dvwa-login
```

Verified result:

- Candidate count: 1
- Test requests: 4
- Finding: `GET /vulnerabilities/fi/?page=...`
- Vulnerable parameter: `page`
- Payload: `../../../../../../etc/passwd`
- Evidence: `unix_passwd`, including `root:x:0:0:root:/root:/bin/bash`

The JSON result is saved at `D:\tmp\file_include_scanner\dvwa_scan_results.json`.

## DVWA Deployment Command

The intended Docker command is:

```powershell
$env:DOCKER_CONFIG='D:\tmp\docker-config'
docker compose -f 'D:\tmp\dvwa\DVWA\compose.yml' -p dvwa up -d
```

Useful status command:

```powershell
$env:DOCKER_CONFIG='D:\tmp\docker-config'
docker compose -f 'D:\tmp\dvwa\DVWA\compose.yml' -p dvwa ps
```

If the database ever needs to be reset, visit:

```text
http://127.0.0.1:4280/setup.php
```

Click `Create / Reset Database`, log in with `admin/password`, and set
security level to `low`.

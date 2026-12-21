# 2026-12-21 CVE-Fix: Basis per Digest gepinnt (vorher floating python:3.12-slim, 11 HIGH
# in openssl/glibc/zstd/shadow). spur.py braucht nur die Standardbibliothek.
FROM python:3.12-slim-trixie@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
COPY spur.py /spur.py
EXPOSE 8099
CMD ["python","-u","/spur.py"]

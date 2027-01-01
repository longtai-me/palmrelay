FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY multi_relay.py multi_auth.py webauthn_hw.py mailer.py billing.py oauth.py mcp_defenses.py mcp_tools.json e2ee_crypto.py fido-roots.pem ./
COPY site ./site
USER 10790:10790
CMD ["uvicorn", "multi_relay:app", "--host", "0.0.0.0", "--port", "8790", "--ws-max-size", "29360128"]

FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
COPY database/ ./database/
COPY migrations/ ./migrations/
COPY netguard/ ./netguard/
COPY static/ ./static/
COPY templates/ ./templates/
RUN useradd --system --create-home netguard \
    && mkdir -p /app/instance /app/reports \
    && chown netguard:netguard /app/instance /app/reports
USER netguard
EXPOSE 5050
CMD ["python", "demo_app.py", "--host", "0.0.0.0"]

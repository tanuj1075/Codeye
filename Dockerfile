FROM python:3.12-slim AS backend

WORKDIR /app
COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir -r ./backend/requirements.txt

COPY backend ./backend
COPY sample_data ./sample_data
RUN mkdir -p /app/storage/uploads /app/storage/reports /app/storage/evidence

WORKDIR /app/backend
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

FROM python:3.15-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .

# Dentro del contenedor la app debe escuchar en todas sus interfaces para ser publicada
ENV APP_HOST=0.0.0.0
EXPOSE 5000
CMD ["python", "app.py"]
